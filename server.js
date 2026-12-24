require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const PDFDocument = require('pdfkit');
const QRCode = require('qrcode');
const { z } = require('zod');
const { PrismaClient } = require('@prisma/client');

let nodemailer = null;
try { nodemailer = require('nodemailer'); } catch {}

const prisma = new PrismaClient();
const app = express();

const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const JWT_SECRET = process.env.JWT_SECRET || (IS_PROD ? '' : 'dev-only-secret-change-in-prod');

if (IS_PROD && (!JWT_SECRET || JWT_SECRET.length < 16)) {
  console.error('FATAL: JWT_SECRET must be set (min 16 chars) in production.');
  process.exit(1);
}

app.set('trust proxy', 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(
  cors({
    origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',') : '*',
  })
);
app.use(express.json({ limit: '3mb' }));
app.use(
  express.static(path.join(__dirname, 'public'), {
    dotfiles: 'allow',
    setHeaders: (res, filePath) => {
      if (
        filePath.endsWith('index.html') ||
        filePath.endsWith('sw.js') ||
        filePath.endsWith('manifest.json')
      ) {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');
      }
    },
  })
);

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again in a minute.' },
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again after 15 minutes.' },
});

const demoLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many demo requests. Please try again in a few minutes.' },
});

const publicRequestLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many society onboarding requests. Please try again later.' },
});

const forgotPwdLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many OTP attempts. Please try again after 15 minutes.' },
});

app.use('/api', apiLimiter);

// --- Helpers ---
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

const ADMIN_ROLES = ['ADMIN', 'PRESIDENT', 'SECRETARY', 'TREASURER', 'ACCOUNTANT'];
const FINANCE_ROLES = ['ADMIN', 'PRESIDENT', 'TREASURER', 'ACCOUNTANT'];
const MANAGER_ROLES = ['ADMIN', 'PRESIDENT', 'SECRETARY'];

const round2 = (n) => Math.round((Number(n) || 0) * 100) / 100;
const toPaise = (n) => Math.round((Number(n) || 0) * 100);

function getStartOfTodayIST() {
  const istNow = new Date(Date.now() + 5.5 * 60 * 60 * 1000);
  const istDateStr = istNow.toISOString().slice(0, 10);
  return new Date(`${istDateStr}T00:00:00.000+05:30`);
}

function csvCell(val) {
  let str = String(val ?? '');
  if (/^[=+\-@]/.test(str)) str = "'" + str;
  return `"${str.replace(/"/g, '""')}"`;
}

function buildPdfBuffer(docOptions, drawFn) {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument(docOptions);
    const chunks = [];
    doc.on('data', (chunk) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
    try {
      drawFn(doc);
      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}

function isSmtpConfigured() {
  return Boolean(
    (process.env.BREVO_API_KEY && process.env.BREVO_SENDER_EMAIL) ||
    (nodemailer && process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS)
  );
}

async function sendEmailSafe({ to, subject, text }) {
  // 1. Brevo HTTP API (Works 100% on Render Free Tier via HTTPS Port 443)
  if (process.env.BREVO_API_KEY && process.env.BREVO_SENDER_EMAIL) {
    try {
      const resp = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          'api-key': process.env.BREVO_API_KEY,
        },
        body: JSON.stringify({
          sender: {
            name: process.env.BREVO_SENDER_NAME || 'NivasDesk Support',
            email: process.env.BREVO_SENDER_EMAIL,
          },
          to: [{ email: to }],
          subject,
          textContent: text,
        }),
      });
      if (!resp.ok) {
        const errTxt = await resp.text();
        console.error('Brevo API error:', errTxt);
        return { sent: false, smtpConfigured: true, error: 'Email provider rejected request' };
      }
      return { sent: true, smtpConfigured: true };
    } catch (err) {
      console.error('Brevo API fetch error:', err.message);
      return { sent: false, smtpConfigured: true, error: err.message };
    }
  }

  // 2. Fallback: Standard SMTP (Localhost or Paid Render plans)
  if (nodemailer && process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
    try {
      const transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: Number(process.env.SMTP_PORT || 587),
        secure: Number(process.env.SMTP_PORT) === 465,
        auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
      });
      await transporter.sendMail({
        from: process.env.SMTP_FROM || process.env.SMTP_USER,
        to,
        subject,
        text,
      });
      return { sent: true, smtpConfigured: true };
    } catch (err) {
      console.error('Email send error:', err.message);
      return { sent: false, smtpConfigured: true, error: err.message };
    }
  }

  return { sent: false, smtpConfigured: false };
}

async function logAudit(req, { action, entityType, entityId = null, details = null, associationId = undefined }) {
  try {
    await prisma.auditLog.create({
      data: {
        actorId: req.user?.id || 'SYSTEM',
        actorName: req.user?.name || 'System',
        actorRole: req.user?.role || 'SYSTEM',
        action,
        entityType,
        entityId,
        details,
        associationId: associationId !== undefined ? associationId : req.user?.associationId || null,
      },
    });
  } catch (err) {
    console.error('Audit log error:', err.message);
  }
}

function isDemoAssociation(assoc) {
  if (!assoc) return false;
  return Boolean(assoc.isDemo) || assoc.name === 'Emerald Heights Residency' || assoc.upiId === 'emeraldheights@sbi';
}

let isSeedingDemo = false;

// --- Showcase Demo Society Builder ---
async function createShowcaseDemoSociety() {
  const existingDemoAssoc = await prisma.association.findFirst({
    where: {
      OR: [
        { isDemo: true },
        { name: 'Emerald Heights Residency' },
        { upiId: 'emeraldheights@sbi' },
      ],
    },
  });

  if (existingDemoAssoc) {
    if (!existingDemoAssoc.isDemo || existingDemoAssoc.monthlySaasFee !== 0) {
      await prisma.association.update({
        where: { id: existingDemoAssoc.id },
        data: { isDemo: true, monthlySaasFee: 0 },
      }).catch(() => {});
    }
    return { alreadyExists: true, associationId: existingDemoAssoc.id, message: 'Showcase Demo Society already exists.' };
  }

  const existingDemoUser = await prisma.user.findFirst({
    where: {
      email: {
        in: [
          'demo.admin@emeraldheights.in',
          'demo.treasurer@emeraldheights.in',
          'demo.owner@emeraldheights.in',
          'demo.tenant@emeraldheights.in',
          'demo.gate@emeraldheights.in',
        ],
      },
    },
  });

  if (existingDemoUser) {
    return { alreadyExists: true, associationId: existingDemoUser.associationId, message: 'Demo users already exist. Delete existing demo society/users first.' };
  }

  const hash = await bcrypt.hash('Demo@2027', 12);

  const assoc = await prisma.association.create({
    data: {
      name: 'Emerald Heights Residency',
      shortCode: 'EH',
      address: 'Plot 24, Sector 18, New Town, Kolkata - 700156',
      upiId: 'emeraldheights@sbi',
      bankAccountName: 'HDFC Society Current A/c',
      billingMode: 'PER_SQFT',
      ratePerSqFt: 3.5,
      fixedMonthlyFee: 3000,
      lateFeeAmount: 250,
      gstApplicable: true,
      subscriptionPlan: 'PRO',
      monthlySaasFee: 0,
      isDemo: true,
      isActive: true,
    },
  });

  const flatSpecs = [
    { tower: 'A', floor: 1, flatNumber: 'A-101', flatType: '2BHK', areaSqFt: 1150, occupancyStatus: 'OCCUPIED', parkingSlot: 'P-101', owner: 'Anirban Chatterjee', mobile: '9830011101', resType: 'OWNER_FAMILY' },
    { tower: 'A', floor: 1, flatNumber: 'A-102', flatType: '3BHK', areaSqFt: 1550, occupancyStatus: 'OCCUPIED', parkingSlot: 'P-102', owner: 'Meera Kulkarni', mobile: '9830011102', resType: 'TENANT', tenant: 'Siddharth Roy' },
    { tower: 'B', floor: 2, flatNumber: 'B-201', flatType: '4BHK', areaSqFt: 2600, occupancyStatus: 'OCCUPIED', parkingSlot: 'P-201', owner: 'Vikramaditya Sen', mobile: '9830011103', resType: 'OWNER_FAMILY' },
    { tower: 'B', floor: 2, flatNumber: 'B-202', flatType: '2BHK', areaSqFt: 1100, occupancyStatus: 'VACANT', parkingSlot: 'P-202', owner: 'Kavita Joshi', mobile: '9830011104', resType: 'OWNER_FAMILY' },
  ];

  const flats = [];
  for (const f of flatSpecs) {
    const flat = await prisma.flat.create({
      data: {
        tower: f.tower,
        floor: f.floor,
        flatNumber: f.flatNumber,
        flatType: f.flatType,
        areaSqFt: f.areaSqFt,
        occupancyStatus: f.occupancyStatus,
        parkingSlot: f.parkingSlot,
        associationId: assoc.id,
        owners: { create: { name: f.owner, mobile: f.mobile, kycDocNo: 'KYC-VERIFIED' } },
        residents: f.occupancyStatus === 'OCCUPIED'
          ? { create: { name: f.tenant || f.owner, mobile: f.mobile, residentType: f.resType, familyCount: 3 } }
          : undefined,
      },
    });
    flats.push(flat);
  }

  const [demoAdmin, demoTreasurer, demoOwner] = await Promise.all([
    prisma.user.create({
      data: {
        name: 'Suresh Menon (Admin)',
        email: 'demo.admin@emeraldheights.in',
        phone: '9830090001',
        passwordHash: hash,
        role: 'ADMIN',
        mustChangePassword: false,
        associationId: assoc.id,
      },
    }),
    prisma.user.create({
      data: {
        name: 'Neha Agarwal (Treasurer)',
        email: 'demo.treasurer@emeraldheights.in',
        phone: '9830090002',
        passwordHash: hash,
        role: 'TREASURER',
        mustChangePassword: false,
        associationId: assoc.id,
      },
    }),
    prisma.user.create({
      data: {
        name: 'Anirban Chatterjee (A-101)',
        email: 'demo.owner@emeraldheights.in',
        phone: '9830011101',
        passwordHash: hash,
        role: 'OWNER',
        mustChangePassword: false,
        associationId: assoc.id,
        flatId: flats[0].id,
      },
    }),
  ]);

  await prisma.user.createMany({
    data: [
      {
        name: 'Siddharth Roy (A-102)',
        email: 'demo.tenant@emeraldheights.in',
        phone: '9830011102',
        passwordHash: hash,
        role: 'TENANT',
        mustChangePassword: false,
        associationId: assoc.id,
        flatId: flats[1].id,
      },
      {
        name: 'Bahadur Singh (Main Gate)',
        email: 'demo.gate@emeraldheights.in',
        phone: '9830090003',
        passwordHash: hash,
        role: 'SECURITY',
        mustChangePassword: false,
        associationId: assoc.id,
      },
    ],
  });

  const inv1Paid = await prisma.invoice.create({
    data: {
      invoiceNo: 'INV-EH-202612-A101',
      billingMonth: '2026-12',
      baseAmount: 4025,
      extraCharges: 200,
      lateFee: 0,
      gstAmount: 0,
      totalAmount: 4225,
      paidAmount: 4225,
      status: 'PAID',
      dueDate: new Date(Date.now() - 15 * 86400000),
      flatId: flats[0].id,
      associationId: assoc.id,
    },
  });

  await prisma.payment.create({
    data: {
      receiptNo: 'RCPT-EH-1001',
      amount: 4225,
      mode: 'UPI',
      transactionId: '634192847510',
      verifiedBy: demoTreasurer.name,
      invoiceId: inv1Paid.id,
      flatId: flats[0].id,
      associationId: assoc.id,
    },
  });

  const inv1Pending = await prisma.invoice.create({
    data: {
      invoiceNo: 'INV-EH-202701-A101',
      billingMonth: '2027-01',
      baseAmount: 4025,
      extraCharges: 200,
      lateFee: 0,
      gstAmount: 0,
      totalAmount: 4225,
      paidAmount: 0,
      status: 'UNPAID',
      dueDate: new Date(Date.now() + 7 * 86400000),
      flatId: flats[0].id,
      associationId: assoc.id,
    },
  });

  await prisma.paymentClaim.create({
    data: {
      amount: 4225,
      mode: 'UPI',
      utrNumber: '708419283746',
      remarks: 'Paid via GPay for Jan Maintenance',
      status: 'PENDING',
      submittedByUserId: demoOwner.id,
      submittedByName: demoOwner.name,
      invoiceId: inv1Pending.id,
      flatId: flats[0].id,
      associationId: assoc.id,
    },
  });

  await prisma.invoice.create({
    data: {
      invoiceNo: 'INV-EH-202701-A102',
      billingMonth: '2027-01',
      baseAmount: 5425,
      extraCharges: 250,
      lateFee: 250,
      gstAmount: 0,
      totalAmount: 5925,
      paidAmount: 0,
      status: 'UNPAID',
      dueDate: new Date(Date.now() - 2 * 86400000),
      flatId: flats[1].id,
      associationId: assoc.id,
    },
  });

  const inv3Gst = await prisma.invoice.create({
    data: {
      invoiceNo: 'INV-EH-202701-B201',
      billingMonth: '2027-01',
      baseAmount: 9100,
      extraCharges: 0,
      lateFee: 0,
      gstAmount: 1638,
      totalAmount: 10738,
      paidAmount: 10738,
      status: 'PAID',
      dueDate: new Date(Date.now() + 5 * 86400000),
      flatId: flats[2].id,
      associationId: assoc.id,
    },
  });

  await prisma.payment.create({
    data: {
      receiptNo: 'RCPT-EH-1002',
      amount: 10738,
      mode: 'NEFT',
      transactionId: 'HDFCN2027019881',
      verifiedBy: demoTreasurer.name,
      invoiceId: inv3Gst.id,
      flatId: flats[2].id,
      associationId: assoc.id,
    },
  });

  await prisma.expense.createMany({
    data: [
      { category: 'Electricity', vendorName: 'CESC Utility', description: 'Common Area & Lift Power Bill', amount: 18500, mode: 'BANK', voucherNo: 'VCH-101', associationId: assoc.id },
      { category: 'Lift Maintenance', vendorName: 'Kone Elevators', description: 'Quarterly Preventive Service', amount: 12000, mode: 'BANK', voucherNo: 'VCH-102', associationId: assoc.id },
      { category: 'Security Service', vendorName: 'Shield Guards Pvt Ltd', description: 'Monthly Gate Guard Contract', amount: 32000, mode: 'BANK', voucherNo: 'VCH-103', associationId: assoc.id },
    ],
  });

  await prisma.journalEntry.createMany({
    data: [
      { description: 'Monthly Maintenance Bill (A-101 - 2026-12)', debitAccount: 'Accounts Receivable (A-101)', creditAccount: 'Maintenance Income', amount: 4225, refType: 'INVOICE', associationId: assoc.id },
      { description: 'Verified UPI Receipt (A-101) - RCPT-EH-1001', debitAccount: 'HDFC Society Current A/c', creditAccount: 'Accounts Receivable (A-101)', amount: 4225, refType: 'PAYMENT', associationId: assoc.id },
      { description: 'Verified NEFT Receipt (B-201) - RCPT-EH-1002', debitAccount: 'HDFC Society Current A/c', creditAccount: 'Accounts Receivable (B-201)', amount: 10738, refType: 'PAYMENT', associationId: assoc.id },
      { description: 'Expense: Electricity (CESC Utility)', debitAccount: 'Electricity Expense', creditAccount: 'HDFC Society Current A/c', amount: 18500, refType: 'EXPENSE', associationId: assoc.id },
      { description: 'Expense: Security Service (Shield Guards)', debitAccount: 'Security Service Expense', creditAccount: 'HDFC Society Current A/c', amount: 32000, refType: 'EXPENSE', associationId: assoc.id },
    ],
  });

  await prisma.staff.createMany({
    data: [
      { name: 'Bahadur Singh', phone: '9830090003', role: 'Security Guard', monthlySalary: 16000, shift: 'Day', associationId: assoc.id },
      { name: 'Lakshmi Devi', phone: '9830090004', role: 'Housekeeping', monthlySalary: 11500, shift: 'Morning', associationId: assoc.id },
      { name: 'Raju Das', phone: '9830090005', role: 'Electrician', monthlySalary: 18000, shift: 'Day', associationId: assoc.id },
    ],
  });

  await prisma.vendor.createMany({
    data: [
      { companyName: 'Kone Elevators India', serviceType: 'Lift AMC', contactPerson: 'R. Sen', phone: '9830080001', amcAmount: 48000, contractEnd: new Date(Date.now() + 180 * 86400000), associationId: assoc.id },
      { companyName: 'SecureEye Systems', serviceType: 'CCTV & Intercom AMC', contactPerson: 'P. Bose', phone: '9830080002', amcAmount: 15000, contractEnd: new Date(Date.now() + 120 * 86400000), associationId: assoc.id },
    ],
  });

  const poll1 = await prisma.poll.create({
    data: {
      title: 'Solar Rooftop Installation for Common Area Lighting',
      description: 'Proposal to install 10kW solar panels on Tower A & B terrace to reduce common electricity bills by 60%.',
      meetingType: 'AGM',
      status: 'ACTIVE',
      endsAt: new Date(Date.now() + 14 * 86400000),
      associationId: assoc.id,
      options: { create: [{ label: 'Yes - Approve Proposal' }, { label: 'No - Defer to Next AGM' }, { label: 'Abstain' }] },
    },
    include: { options: true },
  });

  await prisma.vote.create({
    data: {
      pollId: poll1.id,
      optionId: poll1.options[0].id,
      flatId: flats[2].id,
      userId: demoAdmin.id,
    },
  });

  await prisma.poll.create({
    data: {
      title: 'Extend Weekend Clubhouse Timings till 10:30 PM',
      description: 'Based on resident requests, extend weekend gym & clubhouse hours by 1 hour.',
      meetingType: 'GENERAL',
      status: 'CLOSED',
      endsAt: new Date(Date.now() - 3 * 86400000),
      associationId: assoc.id,
      options: { create: [{ label: 'Yes - Extend Timings' }, { label: 'No - Keep 9:30 PM' }] },
    },
  });

  await prisma.document.createMany({
    data: [
      { title: 'Society Bye-Laws & Registration Certificate', category: 'BYE_LAWS', externalUrl: 'https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf', uploadedBy: demoAdmin.name, associationId: assoc.id },
      { title: 'Annual Audited Financial Report', category: 'AUDIT_REPORT', externalUrl: 'https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf', uploadedBy: demoTreasurer.name, associationId: assoc.id },
    ],
  });

  await prisma.complaint.createMany({
    data: [
      { ticketNo: 'CMP-EH-101', category: 'Plumbing', title: 'Basement Pillar-4 Water Seepage', description: 'Minor leakage noticed near parking slot P-101 ceiling pipe.', priority: 'HIGH', status: 'OPEN', flatId: flats[0].id, associationId: assoc.id },
      { ticketNo: 'CMP-EH-102', category: 'Lift', title: 'Tower A Lift Cabin Fan Noise', description: 'Exhaust fan making rattling sound on floors 1 to 3.', priority: 'MEDIUM', status: 'RESOLVED', assignedTo: 'Kone Technician', flatId: flats[1].id, associationId: assoc.id },
    ],
  });

  await prisma.visitor.createMany({
    data: [
      { name: 'Amazon Delivery (Rohan)', phone: '9830070001', purpose: 'Delivery', vehicleNo: 'WB-02-AK-4421', status: 'PENDING', flatId: flats[0].id, associationId: assoc.id },
      { name: 'Dr. Subhashis Roy', phone: '9830070002', purpose: 'Guest', vehicleNo: 'WB-06-M-9012', status: 'APPROVED', flatId: flats[1].id, associationId: assoc.id },
      { name: 'BlueDart Courier', phone: '9830070003', purpose: 'Delivery', status: 'CHECKED_OUT', flatId: flats[2].id, associationId: assoc.id },
    ],
  });

  await prisma.notice.createMany({
    data: [
      { title: 'Annual General Meeting (AGM) Schedule', category: 'Meeting', message: 'The Quarterly General Meeting will be held this Sunday at 11:00 AM in the Society Clubhouse. All flat owners are requested to attend.', associationId: assoc.id },
      { title: 'Overhead Water Tank Cleaning', category: 'Maintenance', message: 'Water supply will remain paused on Wednesday between 11:00 AM and 2:00 PM for scheduled tank sanitization.', associationId: assoc.id },
    ],
  });

  await prisma.auditLog.createMany({
    data: [
      { actorId: demoAdmin.id, actorName: demoAdmin.name, actorRole: 'ADMIN', action: 'GENERATE_BILLS', entityType: 'Invoice', details: 'Generated monthly maintenance bills for 2027-01', associationId: assoc.id },
      { actorId: demoTreasurer.id, actorName: demoTreasurer.name, actorRole: 'TREASURER', action: 'PAYMENT_CLAIM_APPROVE', entityType: 'PaymentClaim', details: 'Verified UTR 634192847510 (A-101)', associationId: assoc.id },
    ],
  });

  return { alreadyExists: false, associationId: assoc.id, name: assoc.name };
}

// --- Health Check ---
app.get('/health', asyncHandler(async (req, res) => {
  await prisma.$queryRaw`SELECT 1`;
  res.status(200).json({ status: 'ok', time: new Date().toISOString() });
}));

// ==========================
// PUBLIC DEMO & SOCIETY REQUESTS
// ==========================
app.post('/api/public/demo-login', demoLoginLimiter, asyncHandler(async (req, res) => {
  const { role } = z.object({
    role: z.enum(['ADMIN', 'TREASURER', 'OWNER', 'TENANT', 'SECURITY']).default('ADMIN'),
  }).parse(req.body || {});

  const emailMap = {
    ADMIN: 'demo.admin@emeraldheights.in',
    TREASURER: 'demo.treasurer@emeraldheights.in',
    OWNER: 'demo.owner@emeraldheights.in',
    TENANT: 'demo.tenant@emeraldheights.in',
    SECURITY: 'demo.gate@emeraldheights.in',
  };

  if (!isSeedingDemo) {
    isSeedingDemo = true;
    try {
      await createShowcaseDemoSociety();
    } finally {
      isSeedingDemo = false;
    }
  }

  const user = await prisma.user.findUnique({
    where: { email: emailMap[role] },
    include: { association: true, flat: true },
  });

  if (!user || !user.isActive || !user.association?.isActive) {
    return res.status(503).json({ error: 'Demo environment is temporarily unavailable. Please try again.' });
  }

  await prisma.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } });

  const token = jwt.sign(
    { id: user.id, name: user.name, role: user.role, associationId: user.associationId, flatId: user.flatId },
    JWT_SECRET,
    { expiresIn: '1d' }
  );

  res.json({
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      mustChangePassword: false,
      flatNumber: user.flat?.flatNumber || null,
      association: user.association,
    },
  });
}));

app.post('/api/public/society-requests', publicRequestLimiter, asyncHandler(async (req, res) => {
  const schema = z.object({
    societyName: z.string().trim().min(2, 'Society name is required').max(120),
    shortCode: z.string().trim().min(2, 'Short code (2-4 letters) is required').max(4),
    address: z.string().trim().min(4, 'Society address is required').max(300),
    totalFlats: z.coerce.number().int().min(1, 'Total flats must be at least 1').max(10000),
    requesterName: z.string().trim().min(2, 'Your name is required').max(100),
    requesterEmail: z.string().trim().email('Valid email address is required'),
    requesterPhone: z.string().trim().min(8, 'Valid mobile number is required').max(20),
    password: z.string().min(6, 'Password must be at least 6 characters').max(100),
    upiId: z.string().trim().max(100).optional().nullable().or(z.literal('')),
    notes: z.string().trim().max(500).optional().nullable().or(z.literal('')),
  });

  const d = schema.parse(req.body);
  const cleanEmail = d.requesterEmail.toLowerCase();

  const existingUser = await prisma.user.findUnique({ where: { email: cleanEmail } });
  if (existingUser) {
    return res.status(409).json({ error: 'An account with this email already exists. Please sign in or use a different email.' });
  }

  const existingPending = await prisma.societyRequest.findFirst({
    where: {
      requesterEmail: cleanEmail,
      status: { in: ['PENDING', 'CONTACTED'] },
    },
  });
  if (existingPending) {
    return res.status(409).json({ error: `A request for "${existingPending.societyName}" with this email is already under review.` });
  }

  const passwordHash = await bcrypt.hash(d.password, 12);

  const created = await prisma.societyRequest.create({
    data: {
      societyName: d.societyName,
      shortCode: d.shortCode.toUpperCase(),
      address: d.address,
      totalFlats: d.totalFlats,
      requesterName: d.requesterName,
      requesterEmail: cleanEmail,
      requesterPhone: d.requesterPhone,
      passwordHash,
      upiId: d.upiId ? d.upiId : null,
      notes: d.notes ? d.notes : null,
      status: 'PENDING',
    },
    select: {
      id: true,
      societyName: true,
      shortCode: true,
      requesterEmail: true,
      status: true,
      createdAt: true,
    },
  });

  res.status(201).json({
    message: 'Request submitted! Once Super Admin approves your society, you can sign in using your email and the password you just set.',
    request: created,
  });
}));

// --- Auth & RBAC Middleware ---
const authenticate = asyncHandler(async (req, res, next) => {
  const header = req.headers.authorization;
  const isDownloadRoute =
    req.method === 'GET' &&
    (req.path.endsWith('/pdf') || req.path.endsWith('/download') || req.path.endsWith('/export-ledger'));

  let rawToken = null;
  if (header && header.startsWith('Bearer ')) {
    rawToken = header.split(' ')[1];
  } else if (isDownloadRoute && typeof req.query.dl === 'string' && req.query.dl.length > 10) {
    rawToken = req.query.dl;
  }

  if (!rawToken) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  let payload;
  try {
    payload = jwt.verify(rawToken, JWT_SECRET);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  if (!header && payload.purpose !== 'DOWNLOAD') {
    return res.status(401).json({ error: 'Invalid download token' });
  }

  const user = await prisma.user.findUnique({
    where: { id: payload.id },
    include: { association: true },
  });
  if (!user || !user.isActive) {
    return res.status(401).json({ error: 'Account inactive or not found' });
  }

  const canImpersonate = (payload.impersonatedBySuperAdmin || payload.purpose === 'DOWNLOAD') && user.role === 'SUPER_ADMIN';
  const effectiveRole = canImpersonate && payload.role ? payload.role : user.role;
  const effectiveAssocId = canImpersonate && payload.associationId !== undefined ? payload.associationId : user.associationId;

  if (effectiveAssocId && effectiveRole !== 'SUPER_ADMIN') {
    const assoc = await prisma.association.findUnique({ where: { id: effectiveAssocId } });
    if (!assoc || !assoc.isActive) {
      return res.status(403).json({ error: 'Society access is currently suspended. Contact management.' });
    }
  }

  req.user = {
    id: user.id,
    name: payload.name || user.name,
    role: effectiveRole,
    associationId: effectiveAssocId,
    flatId: user.flatId,
  };
  next();
});

function allowRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Access denied for your role' });
    }
    next();
  };
}

// --- Bootstrap Production Super Admin & Optional Demo Seed ---
async function bootstrapDatabase() {
  const superEmail = process.env.SUPERADMIN_EMAIL || 'superadmin@saas.in';
  const superPass = process.env.SUPERADMIN_PASSWORD || (IS_PROD ? null : '123456');

  const existingSuper = await prisma.user.findFirst({ where: { role: 'SUPER_ADMIN' } });
  if (!existingSuper && superPass) {
    const hash = await bcrypt.hash(superPass, 12);
    await prisma.user.create({
      data: {
        name: 'Platform Super Admin',
        email: superEmail.toLowerCase(),
        phone: '9999999999',
        passwordHash: hash,
        role: 'SUPER_ADMIN',
      },
    });
    console.log(`Bootstrapped SUPER_ADMIN: ${superEmail}`);
  }

  if (process.env.ENABLE_DEMO_SEED === 'true') {
    await createShowcaseDemoSociety();
    console.log('Demo seed verified.');
  } else {
    console.log('Database ready.');
  }
}

// ==========================
// AUTH & USER MANAGEMENT
// ==========================
app.post('/api/auth/login', loginLimiter, asyncHandler(async (req, res) => {
  const schema = z.object({
    email: z.string().email(),
    password: z.string().min(1),
  });
  const { email, password } = schema.parse(req.body);
  const cleanEmail = email.toLowerCase().trim();

  const user = await prisma.user.findUnique({
    where: { email: cleanEmail },
    include: { association: true, flat: true },
  });

  if (!user) {
    if (prisma.societyRequest) {
      const pendingReq = await prisma.societyRequest.findFirst({
        where: { requesterEmail: cleanEmail },
        orderBy: { createdAt: 'desc' },
      });
      if (pendingReq && pendingReq.passwordHash && (await bcrypt.compare(password, pendingReq.passwordHash))) {
        if (pendingReq.status === 'REJECTED') {
          return res.status(403).json({
            error: `Your onboarding request for "${pendingReq.societyName}" was not approved.${pendingReq.adminNotes ? ' Note: ' + pendingReq.adminNotes : ''}`,
          });
        }
        return res.status(403).json({
          error: `Your society "${pendingReq.societyName}" is currently ${pendingReq.status}. Please wait for Super Admin approval before signing in.`,
        });
      }
    }
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  if (!user.isActive || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  if (user.association && !user.association.isActive) {
    return res.status(403).json({ error: 'This society account is currently suspended.' });
  }

  await prisma.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } });

  const token = jwt.sign(
    { id: user.id, name: user.name, role: user.role, associationId: user.associationId, flatId: user.flatId },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  res.json({
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      mustChangePassword: user.mustChangePassword,
      flatNumber: user.flat?.flatNumber || null,
      association: user.association,
    },
  });
}));

app.post('/api/auth/download-token', authenticate, asyncHandler(async (req, res) => {
  const dlToken = jwt.sign(
    {
      id: req.user.id,
      name: req.user.name,
      role: req.user.role,
      associationId: req.user.associationId,
      flatId: req.user.flatId,
      purpose: 'DOWNLOAD',
    },
    JWT_SECRET,
    { expiresIn: '2h' }
  );
  res.json({ dlToken });
}));

app.post('/api/auth/change-password', authenticate, asyncHandler(async (req, res) => {
  const schema = z.object({
    currentPassword: z.string().min(1),
    newPassword: z.string().min(8, 'New password must be at least 8 characters'),
  });
  const { currentPassword, newPassword } = schema.parse(req.body);

  const user = await prisma.user.findUnique({ where: { id: req.user.id } });
  if (!user || !(await bcrypt.compare(currentPassword, user.passwordHash))) {
    return res.status(400).json({ error: 'Current password is incorrect' });
  }

  const passwordHash = await bcrypt.hash(newPassword, 12);
  await prisma.user.update({
    where: { id: user.id },
    data: { passwordHash, mustChangePassword: false },
  });
  await logAudit(req, { action: 'CHANGE_PASSWORD', entityType: 'User', entityId: user.id });
  res.json({ message: 'Password updated successfully' });
}));

app.post('/api/auth/forgot-password', forgotPwdLimiter, asyncHandler(async (req, res) => {
  if (!isSmtpConfigured()) {
    return res.status(503).json({
      error: 'Email OTP service is not configured yet. Please ask your Society Admin / Secretary to reset your password.',
    });
  }

  const { email } = z.object({ email: z.string().trim().email('Please enter a valid email address') }).parse(req.body);
  const cleanEmail = email.toLowerCase();

  const user = await prisma.user.findUnique({
    where: { email: cleanEmail },
    include: { association: true },
  });

  if (!user) {
    if (prisma.societyRequest) {
      const pendingReq = await prisma.societyRequest.findFirst({
        where: { requesterEmail: cleanEmail },
        orderBy: { createdAt: 'desc' },
      });
      if (pendingReq) {
        return res.status(403).json({
          error: `Your society "${pendingReq.societyName}" request is currently ${pendingReq.status}. Please wait for Super Admin approval.`,
        });
      }
    }
    return res.status(404).json({
      error: 'This email address is not registered. Please check for typos or contact your Society Admin / Secretary.',
    });
  }

  if (!user.isActive) {
    return res.status(403).json({
      error: 'This account is currently disabled. Please contact your Society Admin / Secretary.',
    });
  }

  if (user.association && !user.association.isActive) {
    return res.status(403).json({ error: 'This society account is currently suspended.' });
  }

  if (isDemoAssociation(user.association)) {
    return res.status(400).json({ error: 'Demo account passwords cannot be changed.' });
  }

  const otp = crypto.randomInt(100000, 1000000).toString();
  const resetOtpHash = await bcrypt.hash(otp, 10);
  const resetOtpExpiresAt = new Date(Date.now() + 10 * 60 * 1000);

  await prisma.user.update({
    where: { id: user.id },
    data: { resetOtpHash, resetOtpExpiresAt, resetOtpAttempts: 0 },
  });

  const mailResult = await sendEmailSafe({
    to: user.email,
    subject: 'NivasDesk Password Reset OTP',
    text: `Hello ${user.name},\n\nYour 6-digit OTP to reset your NivasDesk password is: ${otp}\n\nThis OTP is valid for 10 minutes. Do not share it with anyone.\nIf you did not request this, please ignore this email.\n\nBest regards,\nNivasDesk Team`,
  });

  if (!mailResult.sent) {
    await prisma.user.update({
      where: { id: user.id },
      data: { resetOtpHash: null, resetOtpExpiresAt: null, resetOtpAttempts: 0 },
    });
    return res.status(500).json({ error: 'Failed to send OTP email. Please try again later or contact your Society Admin.' });
  }

  await logAudit(req, {
    action: 'FORGOT_PASSWORD_OTP_SENT',
    entityType: 'User',
    entityId: user.id,
    associationId: user.associationId || null,
  });

  res.json({
    message: 'A 6-digit OTP has been sent to your email (valid for 10 minutes).',
  });
}));

app.post('/api/auth/reset-password', forgotPwdLimiter, asyncHandler(async (req, res) => {
  const schema = z.object({
    email: z.string().trim().email('Valid email is required'),
    otp: z.string().trim().regex(/^\d{6}$/, 'OTP must be a 6-digit number'),
    newPassword: z.string().min(8, 'New password must be at least 8 characters'),
  });
  const { email, otp, newPassword } = schema.parse(req.body);
  const cleanEmail = email.toLowerCase();

  const user = await prisma.user.findUnique({
    where: { email: cleanEmail },
    include: { association: true },
  });

  if (!user || !user.isActive || isDemoAssociation(user.association) || !user.resetOtpHash || !user.resetOtpExpiresAt) {
    return res.status(400).json({ error: 'Invalid or expired OTP. Please request a new one.' });
  }

  if (new Date() > user.resetOtpExpiresAt) {
    await prisma.user.update({
      where: { id: user.id },
      data: { resetOtpHash: null, resetOtpExpiresAt: null, resetOtpAttempts: 0 },
    });
    return res.status(400).json({ error: 'OTP has expired. Please request a new OTP.' });
  }

  if (user.resetOtpAttempts >= 5) {
    await prisma.user.update({
      where: { id: user.id },
      data: { resetOtpHash: null, resetOtpExpiresAt: null, resetOtpAttempts: 0 },
    });
    return res.status(429).json({ error: 'Too many wrong OTP attempts. Please request a new OTP.' });
  }

  const isOtpValid = await bcrypt.compare(otp, user.resetOtpHash);
  if (!isOtpValid) {
    await prisma.user.update({
      where: { id: user.id },
      data: { resetOtpAttempts: { increment: 1 } },
    });
    return res.status(400).json({ error: 'Incorrect OTP. Please check your email and try again.' });
  }

  const passwordHash = await bcrypt.hash(newPassword, 12);
  await prisma.user.update({
    where: { id: user.id },
    data: {
      passwordHash,
      mustChangePassword: false,
      resetOtpHash: null,
      resetOtpExpiresAt: null,
      resetOtpAttempts: 0,
    },
  });

  await logAudit(req, {
    action: 'PASSWORD_RESET_VIA_OTP',
    entityType: 'User',
    entityId: user.id,
    associationId: user.associationId || null,
  });

  res.json({ message: 'Password reset successful! You can now sign in with your new password.' });
}));

app.get('/api/users', authenticate, allowRoles(...MANAGER_ROLES, 'TREASURER'), asyncHandler(async (req, res) => {
  const users = await prisma.user.findMany({
    where: { associationId: req.user.associationId },
    select: {
      id: true, name: true, email: true, phone: true, role: true,
      isActive: true, mustChangePassword: true, lastLoginAt: true, flatId: true,
      flat: { select: { flatNumber: true } }, createdAt: true,
    },
    orderBy: { createdAt: 'desc' },
  });
  res.json(users);
}));

app.post('/api/users', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    name: z.string().min(2),
    email: z.string().email(),
    phone: z.string().min(8),
    password: z.string().min(6),
    role: z.enum(['ADMIN', 'PRESIDENT', 'SECRETARY', 'TREASURER', 'ACCOUNTANT', 'SECURITY', 'OWNER', 'TENANT']),
    flatId: z.string().optional().nullable(),
  });
  const data = schema.parse(req.body);

  if (data.flatId) {
    const flat = await prisma.flat.findFirst({ where: { id: data.flatId, associationId: req.user.associationId } });
    if (!flat) return res.status(400).json({ error: 'Selected flat does not belong to your society' });
  }

  const passwordHash = await bcrypt.hash(data.password, 12);
  const created = await prisma.user.create({
    data: {
      name: data.name.trim(),
      email: data.email.toLowerCase().trim(),
      phone: data.phone.trim(),
      passwordHash,
      role: data.role,
      mustChangePassword: true,
      associationId: req.user.associationId,
      flatId: data.flatId || null,
    },
    select: { id: true, name: true, email: true, role: true, flatId: true },
  });

  await logAudit(req, {
    action: 'CREATE_USER',
    entityType: 'User',
    entityId: created.id,
    details: `Created ${created.role} (${created.email})`,
  });
  res.status(201).json(created);
}));

app.patch('/api/users/:id', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    isActive: z.boolean().optional(),
    newPassword: z.string().min(6).optional(),
    role: z.enum(['ADMIN', 'PRESIDENT', 'SECRETARY', 'TREASURER', 'ACCOUNTANT', 'SECURITY', 'OWNER', 'TENANT']).optional(),
  });
  const data = schema.parse(req.body);

  const target = await prisma.user.findFirst({ where: { id: req.params.id, associationId: req.user.associationId } });
  if (!target) return res.status(404).json({ error: 'User not found in your society' });

  const updateData = {};
  if (typeof data.isActive === 'boolean') updateData.isActive = data.isActive;
  if (data.role) updateData.role = data.role;
  if (data.newPassword) {
    updateData.passwordHash = await bcrypt.hash(data.newPassword, 12);
    updateData.mustChangePassword = true;
  }

  const updated = await prisma.user.update({
    where: { id: target.id },
    data: updateData,
    select: { id: true, name: true, email: true, role: true, isActive: true },
  });
  await logAudit(req, { action: 'UPDATE_USER', entityType: 'User', entityId: target.id });
  res.json(updated);
}));

// ==========================
// FEEDBACK & SUGGESTIONS
// ==========================
app.post('/api/feedback', authenticate, asyncHandler(async (req, res) => {
  if (!prisma.feedback) {
    return res.status(503).json({ error: 'Feedback module is initializing.' });
  }
  const schema = z.object({
    category: z.enum(['SUGGESTION', 'FEATURE_REQUEST', 'BUG_REPORT', 'UI_UX']).default('SUGGESTION'),
    subject: z.string().trim().min(3, 'Subject must be at least 3 characters').max(120),
    message: z.string().trim().min(5, 'Please write a bit more detail').max(1500),
  });
  const data = schema.parse(req.body);

  const user = await prisma.user.findUnique({
    where: { id: req.user.id },
    include: { association: true },
  });

  const fb = await prisma.feedback.create({
    data: {
      category: data.category,
      subject: data.subject,
      message: data.message,
      userId: user.id,
      userName: user.name,
      userEmail: user.email,
      userRole: req.user.role,
      associationId: user.associationId || null,
      associationName: user.association?.name || null,
    },
  });

  res.status(201).json(fb);
}));

app.get('/api/feedback/my', authenticate, asyncHandler(async (req, res) => {
  if (!prisma.feedback) return res.json([]);
  const items = await prisma.feedback.findMany({
    where: { userId: req.user.id },
    orderBy: { createdAt: 'desc' },
  });
  res.json(items);
}));

// ==========================
// ASSOCIATION SETTINGS & DASHBOARD
// ==========================
app.patch('/api/association/settings', authenticate, allowRoles('ADMIN', 'PRESIDENT', 'TREASURER'), asyncHandler(async (req, res) => {
  const schema = z.object({
    name: z.string().trim().min(2).max(120).optional(),
    shortCode: z.string().trim().min(2).max(4).optional(),
    address: z.string().trim().min(3).max(300).optional(),
    upiId: z.string().trim().max(100).optional().nullable().or(z.literal('')),
    bankAccountName: z.string().trim().min(2).max(120).optional(),
    billingMode: z.enum(['PER_SQFT', 'FIXED']).optional(),
    ratePerSqFt: z.coerce.number().positive().optional(),
    fixedMonthlyFee: z.coerce.number().positive().optional(),
    lateFeeAmount: z.coerce.number().min(0).optional(),
    gstApplicable: z.boolean().optional(),
  });
  const parsed = schema.parse(req.body);
  const data = { ...parsed };
  if (data.shortCode) data.shortCode = data.shortCode.toUpperCase();
  if (data.upiId !== undefined) data.upiId = data.upiId ? data.upiId.trim() : null;

  const updated = await prisma.association.update({
    where: { id: req.user.associationId },
    data,
  });
  await logAudit(req, { action: 'UPDATE_SETTINGS', entityType: 'Association', entityId: updated.id, details: 'Updated society details / UPI / billing settings' });
  res.json(updated);
}));

app.get('/api/dashboard', authenticate, asyncHandler(async (req, res) => {
  const { associationId, role, flatId } = req.user;
  if (!associationId) return res.json({});
  const isStaffAdmin = ADMIN_ROLES.includes(role);

  const [totalFlats, occupiedFlats, invoices, expenses, openComplaints, notices, pendingVisitors, pendingClaims] = await Promise.all([
    prisma.flat.count({ where: { associationId } }),
    prisma.flat.count({ where: { associationId, occupancyStatus: 'OCCUPIED' } }),
    prisma.invoice.findMany({ where: isStaffAdmin ? { associationId } : { associationId, flatId: flatId || 'none' } }),
    isStaffAdmin ? prisma.expense.findMany({ where: { associationId } }) : [],
    prisma.complaint.count({ where: isStaffAdmin ? { associationId, status: { not: 'RESOLVED' } } : { associationId, flatId: flatId || 'none', status: { not: 'RESOLVED' } } }),
    prisma.notice.findMany({ where: { associationId }, orderBy: { createdAt: 'desc' }, take: 5 }),
    prisma.visitor.count({ where: isStaffAdmin || role === 'SECURITY' ? { associationId, status: 'PENDING' } : { associationId, flatId: flatId || 'none', status: 'PENDING' } }),
    isStaffAdmin ? prisma.paymentClaim.count({ where: { associationId, status: 'PENDING' } }) : 0,
  ]);

  const totalBilled = round2(invoices.reduce((s, i) => s + Number(i.totalAmount || 0), 0));
  const totalCollected = round2(invoices.reduce((s, i) => s + Number(i.paidAmount || 0), 0));
  const pendingDues = round2(Math.max(0, toPaise(totalBilled) - toPaise(totalCollected)) / 100);

  res.json({
    totalFlats, occupiedFlats, vacantFlats: totalFlats - occupiedFlats,
    totalBilled, totalCollected, pendingDues,
    totalExpenses: round2(expenses.reduce((s, e) => s + Number(e.amount || 0), 0)),
    openComplaints, pendingVisitors, pendingClaims, notices,
  });
}));

// ==========================
// FLATS & RESIDENTS
// ==========================
app.get('/api/flats', authenticate, asyncHandler(async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = [...ADMIN_ROLES, 'SECURITY'].includes(role)
    ? { associationId }
    : { associationId, id: flatId || 'none' };
  const flats = await prisma.flat.findMany({
    where,
    include: { owners: true, residents: { where: { isActive: true } } },
    orderBy: { flatNumber: 'asc' },
  });
  res.json(flats);
}));

app.post('/api/flats', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    tower: z.string().min(1),
    floor: z.coerce.number().int().min(0),
    flatNumber: z.string().min(1),
    flatType: z.string().min(1),
    areaSqFt: z.coerce.number().positive(),
    occupancyStatus: z.enum(['OCCUPIED', 'VACANT']).default('OCCUPIED'),
    parkingSlot: z.string().optional().nullable(),
    ownerName: z.string().min(2),
    ownerMobile: z.string().min(8),
    residentName: z.string().optional().nullable(),
    residentType: z.enum(['OWNER_FAMILY', 'TENANT']).optional(),
  });
  const d = schema.parse(req.body);

  const flat = await prisma.flat.create({
    data: {
      tower: d.tower.trim(),
      floor: d.floor,
      flatNumber: d.flatNumber.trim().toUpperCase(),
      flatType: d.flatType,
      areaSqFt: d.areaSqFt,
      occupancyStatus: d.occupancyStatus,
      parkingSlot: d.parkingSlot || null,
      associationId: req.user.associationId,
      owners: { create: { name: d.ownerName.trim(), mobile: d.ownerMobile.trim() } },
      residents: d.occupancyStatus === 'OCCUPIED'
        ? { create: { name: (d.residentName || d.ownerName).trim(), mobile: d.ownerMobile.trim(), residentType: d.residentType || (d.residentName ? 'TENANT' : 'OWNER_FAMILY') } }
        : undefined,
    },
    include: { owners: true, residents: true },
  });
  await logAudit(req, { action: 'CREATE_FLAT', entityType: 'Flat', entityId: flat.id, details: flat.flatNumber });
  res.status(201).json(flat);
}));

// ==========================
// BILLING, PDF & UTR/CASH VERIFICATION
// ==========================
app.get('/api/invoices', authenticate, asyncHandler(async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = FINANCE_ROLES.includes(role) ? { associationId } : { associationId, flatId: flatId || 'none' };
  const invoices = await prisma.invoice.findMany({
    where,
    include: {
      flat: { include: { owners: true } },
      payments: true,
      paymentClaims: { orderBy: { createdAt: 'desc' } },
    },
    orderBy: { createdAt: 'desc' },
  });
  res.json(invoices);
}));

app.post('/api/invoices/generate', authenticate, allowRoles(...FINANCE_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    billingMonth: z.string().regex(/^\d{4}-\d{2}$/, 'Format must be YYYY-MM'),
    extraCharges: z.coerce.number().min(0).default(0),
    applyLateFeeToDefaulters: z.boolean().default(false),
  });
  const { billingMonth, extraCharges, applyLateFeeToDefaulters } = schema.parse(req.body);
  const { associationId } = req.user;

  const assoc = await prisma.association.findUnique({ where: { id: associationId } });
  const flats = await prisma.flat.findMany({ where: { associationId } });
  const startOfTodayIST = getStartOfTodayIST();
  const safeExtra = round2(extraCharges);

  let createdCount = 0;
  for (const flat of flats) {
    const exists = await prisma.invoice.findFirst({ where: { flatId: flat.id, billingMonth } });
    if (exists) continue;

    const baseAmount = round2(
      assoc.billingMode === 'FIXED' ? assoc.fixedMonthlyFee : flat.areaSqFt * assoc.ratePerSqFt
    );
    let lateFee = 0;
    if (applyLateFeeToDefaulters && assoc.lateFeeAmount > 0) {
      const overduePrev = await prisma.invoice.count({
        where: {
          flatId: flat.id,
          status: { not: 'PAID' },
          dueDate: { lt: startOfTodayIST },
        },
      });
      if (overduePrev > 0) lateFee = round2(assoc.lateFeeAmount);
    }

    const subTotal = round2(baseAmount + safeExtra + lateFee);
    const gstAmount = assoc.gstApplicable && subTotal > 7500 ? Math.round(subTotal * 0.18) : 0;
    const totalAmount = round2(subTotal + gstAmount);

    await prisma.$transaction([
      prisma.invoice.create({
        data: {
          invoiceNo: `INV-${billingMonth.replace('-', '')}-${flat.flatNumber}`,
          billingMonth, baseAmount, extraCharges: safeExtra, lateFee, gstAmount, totalAmount,
          dueDate: new Date(Date.now() + 10 * 86400000), flatId: flat.id, associationId,
        },
      }),
      prisma.journalEntry.create({
        data: {
          description: `Monthly Maintenance Bill (${flat.flatNumber} - ${billingMonth})`,
          debitAccount: `Accounts Receivable (${flat.flatNumber})`,
          creditAccount: gstAmount > 0 ? 'Maintenance Income + GST Payable' : 'Maintenance Income',
          amount: totalAmount, refType: 'INVOICE', associationId,
        },
      }),
    ]);
    createdCount++;
  }

  await logAudit(req, { action: 'GENERATE_BILLS', entityType: 'Invoice', details: `${createdCount} bills for ${billingMonth}` });
  res.json({ message: `${createdCount} monthly invoices generated successfully.` });
}));

app.get('/api/invoices/:id/pdf', authenticate, asyncHandler(async (req, res) => {
  const invoice = await prisma.invoice.findUnique({
    where: { id: req.params.id },
    include: { association: true, flat: { include: { owners: true } } },
  });
  if (!invoice || invoice.associationId !== req.user.associationId) return res.status(404).json({ error: 'Not found' });
  if (!FINANCE_ROLES.includes(req.user.role) && invoice.flatId !== req.user.flatId) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const assoc = invoice.association;
  const due = round2(Math.max(0, toPaise(invoice.totalAmount) - toPaise(invoice.paidAmount)) / 100);
  let qrDataUrl = null;
  if (due > 0 && assoc.upiId) {
    const upiLink = `upi://pay?pa=${assoc.upiId}&pn=${encodeURIComponent(assoc.name)}&am=${due.toFixed(2)}&tn=${invoice.invoiceNo}&cu=INR`;
    qrDataUrl = await QRCode.toDataURL(upiLink, { margin: 1, width: 140 });
  }

  const pdfBuffer = await buildPdfBuffer({ margin: 45, size: 'A4' }, (doc) => {
    doc.rect(45, 45, 505, 84).fill('#1e1b4b');
    doc.circle(85, 87, 24).fill('#4f46e5');
    doc.fillColor('#ffffff').fontSize(15).font('Helvetica-Bold').text(assoc.shortCode, 65, 80, { width: 40, align: 'center' });
    doc.fontSize(15).text(assoc.name, 120, 56, { width: 230, height: 22, ellipsis: true });
    doc.fontSize(8.5).font('Helvetica').fillColor('#c7d2fe').text(assoc.address, 120, 78, { width: 230, height: 24, ellipsis: true });
    doc.text(assoc.upiId ? `UPI ID: ${assoc.upiId}` : `Bank / Office: ${assoc.bankAccountName}`, 120, 106, { width: 230, ellipsis: true });
    doc.fillColor('#ffffff').fontSize(13).font('Helvetica-Bold').text('MAINTENANCE INVOICE', 355, 78, { align: 'right', width: 180 });

    doc.fillColor('#1e293b').fontSize(10).font('Helvetica-Bold');
    doc.text('Billed To:', 45, 148);
    doc.font('Helvetica').text(`Owner: ${invoice.flat.owners[0]?.name || 'Flat Owner'}`, 45, 163, { width: 290, ellipsis: true });
    doc.text(`Flat No: ${invoice.flat.flatNumber} (Tower ${invoice.flat.tower}, ${invoice.flat.areaSqFt} sqft)`, 45, 178);
    doc.text(`Mobile: ${invoice.flat.owners[0]?.mobile || '-'}`, 45, 193);

    doc.font('Helvetica-Bold').text(`Invoice No: ${invoice.invoiceNo}`, 345, 148, { align: 'right', width: 205 });
    doc.font('Helvetica').text(`Billing Month: ${invoice.billingMonth}`, 345, 163, { align: 'right', width: 205 });
    doc.text(`Due Date: ${new Date(invoice.dueDate).toLocaleDateString('en-IN')}`, 345, 178, { align: 'right', width: 205 });
    doc.font('Helvetica-Bold').fillColor(due === 0 ? '#059669' : '#e11d48').text(`Status: ${invoice.status}`, 345, 193, { align: 'right', width: 205 });

    let y = 232;
    doc.rect(45, y, 505, 24).fill('#f1f5f9');
    doc.fillColor('#334155').fontSize(10).font('Helvetica-Bold');
    doc.text('Description', 55, y + 7);
    doc.text('Amount (INR)', 430, y + 7, { width: 110, align: 'right' });

    const baseDesc = assoc.billingMode === 'FIXED'
      ? 'Monthly Fixed Maintenance'
      : `Monthly Maintenance (${invoice.flat.areaSqFt} sqft x Rs. ${assoc.ratePerSqFt})`;

    const rows = [
      [baseDesc, invoice.baseAmount],
      ['Additional / Parking / Generator Charges', invoice.extraCharges],
      ['Late Payment Fee', invoice.lateFee],
      ['GST @ 18% (Applicable if monthly bill > Rs. 7,500)', invoice.gstAmount],
    ];
    y += 28;
    doc.font('Helvetica').fillColor('#1e293b');
    rows.forEach(([label, amt]) => {
      doc.text(label, 55, y);
      doc.text(`Rs. ${Number(amt).toLocaleString('en-IN')}`, 430, y, { width: 110, align: 'right' });
      y += 22;
      doc.moveTo(45, y - 5).lineTo(550, y - 5).strokeColor('#e2e8f0').stroke();
    });

    y += 8;
    doc.font('Helvetica-Bold').fontSize(11);
    doc.text('Total Invoice Amount:', 280, y, { width: 145 });
    doc.text(`Rs. ${invoice.totalAmount.toLocaleString('en-IN')}`, 430, y, { width: 110, align: 'right' });
    y += 20;
    doc.fillColor('#059669').text('Amount Paid:', 280, y, { width: 145 });
    doc.text(`Rs. ${invoice.paidAmount.toLocaleString('en-IN')}`, 430, y, { width: 110, align: 'right' });
    y += 20;
    doc.fillColor(due > 0 ? '#e11d48' : '#059669').fontSize(13).text('Balance Payable:', 280, y, { width: 145 });
    doc.text(`Rs. ${due.toLocaleString('en-IN')}`, 430, y, { width: 110, align: 'right' });

    y += 45;
    doc.rect(45, y, 505, 125).strokeColor('#cbd5e1').stroke();
    if (due > 0 && qrDataUrl) {
      doc.image(Buffer.from(qrDataUrl.split(',')[1], 'base64'), 60, y + 12, { width: 100 });
      doc.fillColor('#1e293b').fontSize(11).font('Helvetica-Bold').text('Scan & Pay via UPI, then submit UTR in Portal', 175, y + 25, { width: 360 });
      doc.fontSize(9).font('Helvetica').fillColor('#475569');
      doc.text('GPay / PhonePe / Paytm / BHIM supported (or pay Cash/Cheque)', 175, y + 45, { width: 360 });
      doc.text(`UPI ID: ${assoc.upiId}`, 175, y + 60, { width: 360 });
      doc.text(`Payable: Rs. ${due.toLocaleString('en-IN')}`, 175, y + 75, { width: 360 });
    } else if (due > 0) {
      doc.fillColor('#1e293b').fontSize(12).font('Helvetica-Bold').text('Payment Instructions (Cash / Cheque / Bank Transfer)', 60, y + 25, { width: 470 });
      doc.fontSize(9).font('Helvetica').fillColor('#475569');
      doc.text(`Payable Amount: Rs. ${due.toLocaleString('en-IN')}`, 60, y + 48);
      doc.text(`Society Account / Office: ${assoc.bankAccountName}`, 60, y + 64, { width: 470 });
      doc.text('Pay via Cash/Cheque to Treasurer or submit Bank/Cash reference in the Portal.', 60, y + 80, { width: 470 });
    } else {
      doc.fillColor('#059669').fontSize(16).font('Helvetica-Bold').text('PAID IN FULL', 60, y + 45);
      doc.fontSize(10).font('Helvetica').fillColor('#475569').text('Thank you for your timely maintenance payment.', 60, y + 70);
    }

    doc.fontSize(8).fillColor('#94a3b8').text('Computer-generated invoice. No physical signature required.', 45, 760, { align: 'center', width: 505 });
  });

  const safeInvNo = String(invoice.invoiceNo || 'Invoice').replace(/[^a-zA-Z0-9._-]/g, '_');
  const disposition = req.query.view === '1' ? 'inline' : 'attachment';
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Length', pdfBuffer.length);
  res.setHeader('Content-Disposition', `${disposition}; filename="Invoice-${safeInvNo}.pdf"`);
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(pdfBuffer);
}));

app.get('/api/payment-claims', authenticate, asyncHandler(async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = FINANCE_ROLES.includes(role) ? { associationId } : { associationId, flatId: flatId || 'none' };
  const claims = await prisma.paymentClaim.findMany({
    where,
    include: { invoice: true, flat: true },
    orderBy: { createdAt: 'desc' },
  });
  res.json(claims);
}));

app.post('/api/payment-claims', authenticate, asyncHandler(async (req, res) => {
  const schema = z.object({
    invoiceId: z.string().min(1),
    amount: z.coerce.number().positive(),
    mode: z.enum(['UPI', 'NEFT', 'IMPS', 'CHEQUE', 'CASH']).default('UPI'),
    utrNumber: z.string().trim().min(4, 'Valid UTR / Reference No (min 4 chars) is required').max(40),
    remarks: z.string().max(200).optional().nullable(),
  });
  const data = schema.parse(req.body);
  const { associationId, role, flatId } = req.user;

  const cleanAmount = round2(data.amount);
  const amountPaise = toPaise(cleanAmount);
  if (amountPaise <= 0) return res.status(400).json({ error: 'Amount must be greater than 0' });

  const normalizedUtr = ['UPI', 'NEFT', 'IMPS'].includes(data.mode)
    ? data.utrNumber.trim().replace(/\s+/g, '').toUpperCase()
    : data.utrNumber.trim().replace(/\s+/g, ' ').toUpperCase();

  if (normalizedUtr.length < 4) {
    return res.status(400).json({ error: 'Valid UTR / Reference No (min 4 chars) is required' });
  }

  const claimResult = await prisma.$transaction(async (tx) => {
    if (['UPI', 'NEFT', 'IMPS'].includes(data.mode)) {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`${associationId}:${normalizedUtr}`}))`;
    }

    const invoice = await tx.invoice.findFirst({ where: { id: data.invoiceId, associationId }, include: { flat: true } });
    if (!invoice) throw Object.assign(new Error('Invoice not found'), { status: 404 });
    if (!FINANCE_ROLES.includes(role) && invoice.flatId !== flatId) {
      throw Object.assign(new Error('You can only submit payment claims for your own flat'), { status: 403 });
    }

    const duePaise = Math.max(0, toPaise(invoice.totalAmount) - toPaise(invoice.paidAmount));
    if (duePaise <= 0) throw Object.assign(new Error('Invoice is already paid in full'), { status: 400 });
    if (amountPaise > duePaise) {
      throw Object.assign(new Error(`Claim amount cannot exceed due amount (Rs. ${(duePaise / 100).toFixed(2)})`), { status: 400 });
    }

    if (['UPI', 'NEFT', 'IMPS'].includes(data.mode)) {
      const existingClaim = await tx.paymentClaim.findFirst({
        where: {
          associationId,
          utrNumber: normalizedUtr,
          status: { in: ['PENDING', 'APPROVED'] },
        },
      });
      if (existingClaim) {
        throw Object.assign(
          new Error(`UTR/Ref "${normalizedUtr}" has already been submitted (${existingClaim.status}).`),
          { status: 409 }
        );
      }

      const existingPayment = await tx.payment.findFirst({
        where: { associationId, transactionId: normalizedUtr },
      });
      if (existingPayment) {
        throw Object.assign(
          new Error(`UTR/Ref "${normalizedUtr}" is already recorded in Receipt ${existingPayment.receiptNo}.`),
          { status: 409 }
        );
      }
    }

    const finalAmount = amountPaise === duePaise
      ? round2(Math.max(0, invoice.totalAmount - invoice.paidAmount))
      : cleanAmount;

    const created = await tx.paymentClaim.create({
      data: {
        amount: finalAmount,
        mode: data.mode,
        utrNumber: normalizedUtr,
        remarks: data.remarks || null,
        submittedByUserId: req.user.id,
        submittedByName: req.user.name,
        invoiceId: invoice.id,
        flatId: invoice.flatId,
        associationId,
      },
    });

    return { created, flatNumber: invoice.flat.flatNumber };
  });

  await logAudit(req, {
    action: 'SUBMIT_PAYMENT_CLAIM',
    entityType: 'PaymentClaim',
    entityId: claimResult.created.id,
    details: `${claimResult.flatNumber} ${claimResult.created.mode} Ref: ${claimResult.created.utrNumber} Rs.${claimResult.created.amount}`,
  });
  res.status(201).json(claimResult.created);
}));

app.post('/api/payment-claims/:id/verify', authenticate, allowRoles(...FINANCE_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    action: z.enum(['APPROVE', 'REJECT']),
    rejectionReason: z.string().max(200).optional().nullable(),
  });
  const { action, rejectionReason } = schema.parse(req.body);
  const { associationId } = req.user;

  const result = await prisma.$transaction(async (tx) => {
    const claim = await tx.paymentClaim.findFirst({
      where: { id: req.params.id, associationId },
      include: { flat: true, association: true },
    });
    if (!claim) throw Object.assign(new Error('Payment claim not found'), { status: 404 });

    if (action === 'REJECT') {
      const lockRes = await tx.paymentClaim.updateMany({
        where: { id: claim.id, associationId, status: 'PENDING' },
        data: {
          status: 'REJECTED',
          rejectionReason: rejectionReason || 'Reference could not be matched',
          verifiedByName: req.user.name,
          verifiedAt: new Date(),
        },
      });
      if (lockRes.count === 0) throw Object.assign(new Error('Claim already processed'), { status: 409 });
      const rejected = await tx.paymentClaim.findUnique({ where: { id: claim.id } });
      return { rejected };
    }

    // 1. Atomic lock on PaymentClaim (prevents double-click duplicate approval)
    const claimLock = await tx.paymentClaim.updateMany({
      where: { id: claim.id, associationId, status: 'PENDING' },
      data: {
        status: 'APPROVED',
        verifiedByName: req.user.name,
        verifiedAt: new Date(),
      },
    });
    if (claimLock.count === 0) {
      throw Object.assign(new Error('Claim already processed'), { status: 409 });
    }

    // 2. Fetch fresh invoice and validate remaining balance in paise
    const invoice = await tx.invoice.findFirst({ where: { id: claim.invoiceId, associationId } });
    if (!invoice) throw Object.assign(new Error('Invoice not found'), { status: 404 });

    const totalPaise = toPaise(invoice.totalAmount);
    const paidPaise = toPaise(invoice.paidAmount);
    const remainingPaise = Math.max(0, totalPaise - paidPaise);
    const claimPaise = toPaise(claim.amount);

    if (remainingPaise <= 0) {
      throw Object.assign(new Error('Invoice is already paid in full'), { status: 400 });
    }
    if (claimPaise > remainingPaise) {
      throw Object.assign(
        new Error(`Claim amount (Rs. ${claim.amount}) exceeds remaining balance (Rs. ${(remainingPaise / 100).toFixed(2)})`),
        { status: 400 }
      );
    }

    const appliedAmount = claimPaise === remainingPaise
      ? round2(Math.max(0, invoice.totalAmount - invoice.paidAmount))
      : round2(claim.amount);
    const newPaidPaise = paidPaise + claimPaise;
    const isPaidInFull = newPaidPaise >= totalPaise;
    const newPaid = isPaidInFull ? round2(invoice.totalAmount) : round2(newPaidPaise / 100);
    const newStatus = isPaidInFull ? 'PAID' : 'PARTIAL';

    // 3. Optimistic atomic update on Invoice (prevents concurrent multi-claim overpayment)
    const invLock = await tx.invoice.updateMany({
      where: { id: invoice.id, associationId, paidAmount: invoice.paidAmount },
      data: { paidAmount: newPaid, status: newStatus },
    });
    if (invLock.count === 0) {
      throw Object.assign(new Error('Invoice balance changed concurrently. Please try again.'), { status: 409 });
    }

    const receiptNo = `RCPT-${Date.now().toString().slice(-6)}-${Math.floor(100 + Math.random() * 900)}`;

    const payment = await tx.payment.create({
      data: {
        receiptNo,
        amount: appliedAmount,
        mode: claim.mode,
        transactionId: claim.utrNumber,
        verifiedBy: req.user.name,
        invoiceId: claim.invoiceId,
        flatId: claim.flatId,
        associationId,
      },
    });

    if (isPaidInFull) {
      await tx.paymentClaim.updateMany({
        where: { invoiceId: claim.invoiceId, associationId, status: 'PENDING', id: { not: claim.id } },
        data: {
          status: 'REJECTED',
          rejectionReason: 'Invoice already paid in full via another verified payment',
          verifiedByName: req.user.name,
          verifiedAt: new Date(),
        },
      });
    }

    await tx.journalEntry.create({
      data: {
        description: `Verified ${claim.mode} Receipt (${claim.flat.flatNumber}) Ref:${claim.utrNumber} - ${receiptNo}`,
        debitAccount: claim.mode === 'CASH' ? 'Cash in Hand' : claim.association.bankAccountName,
        creditAccount: `Accounts Receivable (${claim.flat.flatNumber})`,
        amount: appliedAmount,
        refType: 'PAYMENT',
        associationId,
      },
    });

    const approvedClaim = await tx.paymentClaim.findUnique({ where: { id: claim.id } });
    return { approvedClaim, payment };
  });

  await logAudit(req, {
    action: `PAYMENT_CLAIM_${action}`,
    entityType: 'PaymentClaim',
    entityId: req.params.id,
    details: rejectionReason || 'Verified against bank/cash register',
  });
  res.json(result);
}));

app.post('/api/payments', authenticate, allowRoles(...FINANCE_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    invoiceId: z.string().min(1),
    amount: z.coerce.number().positive(),
    mode: z.enum(['CASH', 'CHEQUE', 'BANK', 'UPI', 'NEFT']),
    transactionId: z.string().optional().nullable(),
  });
  const { invoiceId, amount, mode, transactionId } = schema.parse(req.body);
  const { associationId } = req.user;

  const cleanAmount = round2(amount);
  const payPaise = toPaise(cleanAmount);
  if (payPaise <= 0) return res.status(400).json({ error: 'Amount must be greater than 0' });

  const payment = await prisma.$transaction(async (tx) => {
    const invoice = await tx.invoice.findFirst({
      where: { id: invoiceId, associationId },
      include: { flat: true, association: true },
    });
    if (!invoice) throw Object.assign(new Error('Invoice not found'), { status: 404 });

    const totalPaise = toPaise(invoice.totalAmount);
    const paidPaise = toPaise(invoice.paidAmount);
    const remainingPaise = Math.max(0, totalPaise - paidPaise);
    if (remainingPaise <= 0) throw Object.assign(new Error('Invoice is already paid in full'), { status: 400 });
    if (payPaise > remainingPaise) {
      throw Object.assign(new Error(`Amount exceeds pending balance (Rs. ${(remainingPaise / 100).toFixed(2)})`), { status: 400 });
    }

    const appliedAmount = payPaise === remainingPaise
      ? round2(Math.max(0, invoice.totalAmount - invoice.paidAmount))
      : cleanAmount;
    const newPaidPaise = paidPaise + payPaise;
    const isPaidInFull = newPaidPaise >= totalPaise;
    const newPaid = isPaidInFull ? round2(invoice.totalAmount) : round2(newPaidPaise / 100);
    const newStatus = isPaidInFull ? 'PAID' : 'PARTIAL';

    const invLock = await tx.invoice.updateMany({
      where: { id: invoice.id, associationId, paidAmount: invoice.paidAmount },
      data: { paidAmount: newPaid, status: newStatus },
    });
    if (invLock.count === 0) {
      throw Object.assign(new Error('Invoice balance changed concurrently. Please try again.'), { status: 409 });
    }

    const receiptNo = `RCPT-${Date.now().toString().slice(-6)}-${Math.floor(100 + Math.random() * 900)}`;

    const createdPay = await tx.payment.create({
      data: {
        receiptNo,
        amount: appliedAmount,
        mode,
        transactionId: transactionId ? transactionId.trim().toUpperCase() : `${mode}-${Date.now().toString().slice(-5)}`,
        verifiedBy: req.user.name,
        invoiceId: invoice.id,
        flatId: invoice.flatId,
        associationId,
      },
    });

    if (isPaidInFull) {
      await tx.paymentClaim.updateMany({
        where: { invoiceId: invoice.id, associationId, status: 'PENDING' },
        data: {
          status: 'REJECTED',
          rejectionReason: 'Invoice already paid in full via direct receipt',
          verifiedByName: req.user.name,
          verifiedAt: new Date(),
        },
      });
    }

    await tx.journalEntry.create({
      data: {
        description: `Payment Received (${invoice.flat.flatNumber}, ${mode}) - ${receiptNo}`,
        debitAccount: mode === 'CASH' ? 'Cash in Hand' : invoice.association.bankAccountName,
        creditAccount: `Accounts Receivable (${invoice.flat.flatNumber})`,
        amount: appliedAmount,
        refType: 'PAYMENT',
        associationId,
      },
    });

    return createdPay;
  });

  await logAudit(req, { action: 'DIRECT_PAYMENT_RECORDED', entityType: 'Payment', entityId: payment.id, details: `${mode} Rs.${payment.amount}` });
  res.status(201).json(payment);
}));

app.get('/api/payments/:id/pdf', authenticate, asyncHandler(async (req, res) => {
  const payment = await prisma.payment.findUnique({
    where: { id: req.params.id },
    include: { association: true, invoice: true, flat: { include: { owners: true } } },
  });
  if (!payment || payment.associationId !== req.user.associationId) return res.status(404).json({ error: 'Not found' });
  if (!FINANCE_ROLES.includes(req.user.role) && payment.flatId !== req.user.flatId) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const assoc = payment.association;
  const invDue = round2(Math.max(0, toPaise(payment.invoice.totalAmount) - toPaise(payment.invoice.paidAmount)) / 100);
  const verifyPayload = `VERIFIED|${assoc.name}|${payment.receiptNo}|FLAT:${payment.flat.flatNumber}|AMT:Rs.${payment.amount}|TXN:${payment.transactionId || 'NA'}`;
  const qrDataUrl = await QRCode.toDataURL(verifyPayload, { margin: 1, width: 120 });

  const pdfBuffer = await buildPdfBuffer({ margin: 45, size: 'A5', layout: 'landscape' }, (doc) => {
    doc.rect(35, 35, 525, 68).fill('#064e3b');
    doc.circle(72, 69, 20).fill('#10b981');
    doc.fillColor('#ffffff').fontSize(13).font('Helvetica-Bold').text(assoc.shortCode, 54, 63, { width: 36, align: 'center' });
    doc.fontSize(14).text(assoc.name, 105, 46, { width: 255, height: 18, ellipsis: true });
    doc.fontSize(8).font('Helvetica').fillColor('#a7f3d0').text(assoc.address, 105, 66, { width: 255, height: 24, ellipsis: true });
    doc.fillColor('#ffffff').fontSize(13).font('Helvetica-Bold').text('PAYMENT RECEIPT', 365, 60, { align: 'right', width: 180 });

    doc.fillColor('#1e293b').fontSize(10).font('Helvetica-Bold');
    doc.text(`Receipt No: ${payment.receiptNo}`, 45, 118);
    doc.text(`Date: ${new Date(payment.paidAt).toLocaleDateString('en-IN')}`, 360, 118, { align: 'right', width: 190 });

    doc.font('Helvetica').fontSize(10);
    doc.text(`Received with thanks from: ${payment.flat.owners[0]?.name || 'Member'} (Flat ${payment.flat.flatNumber})`, 45, 146, { width: 380, ellipsis: true });
    doc.text(`Against Invoice: ${payment.invoice.invoiceNo} (${payment.invoice.billingMonth})`, 45, 165);
    doc.text(`Payment Mode: ${payment.mode}   |   Ref / UTR: ${payment.transactionId || '-'}`, 45, 184, { width: 380, ellipsis: true });
    if (payment.verifiedBy) doc.text(`Verified By: ${payment.verifiedBy}`, 45, 202, { width: 380, ellipsis: true });

    doc.rect(45, 226, 360, 56).fill('#ecfdf5');
    doc.fillColor('#065f46').fontSize(14).font('Helvetica-Bold').text(`Amount Received: Rs. ${payment.amount.toLocaleString('en-IN')}`, 58, 238);
    doc.fontSize(9).font('Helvetica').fillColor('#047857').text(
      invDue > 0 ? `Invoice Total: Rs. ${payment.invoice.totalAmount.toLocaleString('en-IN')} | Remaining Balance: Rs. ${invDue.toLocaleString('en-IN')}` : 'Invoice Status: PAID IN FULL',
      58, 260
    );

    doc.image(Buffer.from(qrDataUrl.split(',')[1], 'base64'), 445, 185, { width: 95 });
    doc.fillColor('#64748b').fontSize(7).font('Helvetica').text('Scan to Verify Receipt', 445, 285, { width: 95, align: 'center' });

    doc.fontSize(8).fillColor('#94a3b8').text('Authorized Digital Receipt — Valid without signature', 45, 345);
  });

  const safeRcptNo = String(payment.receiptNo || 'Receipt').replace(/[^a-zA-Z0-9._-]/g, '_');
  const disposition = req.query.view === '1' ? 'inline' : 'attachment';
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Length', pdfBuffer.length);
  res.setHeader('Content-Disposition', `${disposition}; filename="Receipt-${safeRcptNo}.pdf"`);
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(pdfBuffer);
}));

// ==========================
// ACCOUNTING, REPORTS & AUDIT LOGS
// ==========================
app.get('/api/accounting', authenticate, allowRoles(...FINANCE_ROLES, 'SECRETARY'), asyncHandler(async (req, res) => {
  const { associationId } = req.user;
  const [expenses, journals] = await Promise.all([
    prisma.expense.findMany({ where: { associationId }, orderBy: { expenseDate: 'desc' } }),
    prisma.journalEntry.findMany({ where: { associationId }, orderBy: { date: 'desc' }, take: 100 }),
  ]);
  res.json({ expenses, journals });
}));

app.post('/api/expenses', authenticate, allowRoles(...FINANCE_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    category: z.string().min(2),
    vendorName: z.string().min(2),
    description: z.string().min(2),
    amount: z.coerce.number().positive(),
    mode: z.enum(['BANK', 'UPI', 'CASH']).default('BANK'),
    voucherNo: z.string().optional().nullable(),
  });
  const d = schema.parse(req.body);
  const { associationId } = req.user;

  const assoc = await prisma.association.findUnique({ where: { id: associationId } });
  const [expense] = await prisma.$transaction([
    prisma.expense.create({ data: { ...d, voucherNo: d.voucherNo || null, associationId } }),
    prisma.journalEntry.create({
      data: {
        description: `Expense: ${d.category} (${d.vendorName})`,
        debitAccount: `${d.category} Expense`,
        creditAccount: d.mode === 'CASH' ? 'Cash in Hand' : assoc.bankAccountName,
        amount: d.amount,
        refType: 'EXPENSE',
        associationId,
      },
    }),
  ]);
  await logAudit(req, { action: 'RECORD_EXPENSE', entityType: 'Expense', entityId: expense.id, details: `${d.category} Rs.${d.amount}` });
  res.status(201).json(expense);
}));

app.get('/api/reports/defaulters', authenticate, allowRoles(...FINANCE_ROLES, 'SECRETARY'), asyncHandler(async (req, res) => {
  const invoices = await prisma.invoice.findMany({
    where: { associationId: req.user.associationId, status: { not: 'PAID' } },
    include: { flat: { include: { owners: true } } },
    orderBy: { dueDate: 'asc' },
  });
  res.json(
    invoices.map((i) => ({
      invoiceNo: i.invoiceNo,
      billingMonth: i.billingMonth,
      flatNumber: i.flat.flatNumber,
      ownerName: i.flat.owners[0]?.name || '-',
      mobile: i.flat.owners[0]?.mobile || '-',
      totalAmount: i.totalAmount,
      paidAmount: i.paidAmount,
      dueAmount: round2(Math.max(0, toPaise(i.totalAmount) - toPaise(i.paidAmount)) / 100),
      dueDate: i.dueDate,
    }))
  );
}));

app.get('/api/reports/export-ledger', authenticate, allowRoles(...FINANCE_ROLES), asyncHandler(async (req, res) => {
  const journals = await prisma.journalEntry.findMany({
    where: { associationId: req.user.associationId },
    orderBy: { date: 'desc' },
  });
  const header = ['Date', 'Type', 'Description', 'Debit Account', 'Credit Account', 'Amount (INR)'].join(',');
  const rows = journals.map((j) =>
    [
      csvCell(new Date(j.date).toISOString().slice(0, 10)),
      csvCell(j.refType),
      csvCell(j.description),
      csvCell(j.debitAccount),
      csvCell(j.creditAccount),
      csvCell(j.amount),
    ].join(',')
  );
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="General-Ledger.csv"');
  res.send([header, ...rows].join('\n'));
}));

app.get('/api/audit-logs', authenticate, allowRoles(...FINANCE_ROLES), asyncHandler(async (req, res) => {
  const logs = await prisma.auditLog.findMany({
    where: { associationId: req.user.associationId },
    orderBy: { createdAt: 'desc' },
    take: 100,
  });
  res.json(logs);
}));

// ==========================
// COMPLAINTS, NOTICES & VISITORS
// ==========================
app.get('/api/complaints', authenticate, asyncHandler(async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = MANAGER_ROLES.includes(role) ? { associationId } : { associationId, flatId: flatId || 'none' };
  res.json(await prisma.complaint.findMany({ where, include: { flat: true }, orderBy: { createdAt: 'desc' } }));
}));

app.post('/api/complaints', authenticate, asyncHandler(async (req, res) => {
  const schema = z.object({
    category: z.string().min(2),
    title: z.string().min(3),
    description: z.string().min(3),
    priority: z.enum(['LOW', 'MEDIUM', 'HIGH']).default('MEDIUM'),
    flatId: z.string().optional(),
  });
  const d = schema.parse(req.body);
  const targetFlatId = req.user.flatId || d.flatId;
  if (!targetFlatId) return res.status(400).json({ error: 'Flat is required' });

  const flat = await prisma.flat.findFirst({ where: { id: targetFlatId, associationId: req.user.associationId } });
  if (!flat) return res.status(403).json({ error: 'Invalid flat for your society' });

  res.status(201).json(
    await prisma.complaint.create({
      data: {
        ticketNo: `CMP-${Date.now().toString().slice(-4)}`,
        category: d.category,
        title: d.title,
        description: d.description,
        priority: d.priority,
        flatId: flat.id,
        associationId: req.user.associationId,
      },
    })
  );
}));

app.patch('/api/complaints/:id', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const existing = await prisma.complaint.findFirst({
    where: { id: req.params.id, associationId: req.user.associationId },
  });
  if (!existing) return res.status(404).json({ error: 'Complaint not found' });

  const schema = z.object({
    status: z.enum(['OPEN', 'IN_PROGRESS', 'RESOLVED']).optional(),
    assignedTo: z.string().optional().nullable(),
    resolutionNote: z.string().optional().nullable(),
  });
  const data = schema.parse(req.body);
  res.json(await prisma.complaint.update({ where: { id: existing.id }, data }));
}));

app.get('/api/notices', authenticate, asyncHandler(async (req, res) => {
  res.json(await prisma.notice.findMany({ where: { associationId: req.user.associationId }, orderBy: { createdAt: 'desc' } }));
}));

app.post('/api/notices', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({ title: z.string().min(2), category: z.string().min(2), message: z.string().min(2) });
  const d = schema.parse(req.body);
  res.status(201).json(await prisma.notice.create({ data: { ...d, associationId: req.user.associationId } }));
}));

app.get('/api/visitors', authenticate, asyncHandler(async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = ['ADMIN', 'PRESIDENT', 'SECRETARY', 'SECURITY'].includes(role)
    ? { associationId }
    : { associationId, flatId: flatId || 'none' };
  res.json(await prisma.visitor.findMany({ where, include: { flat: true }, orderBy: { checkInAt: 'desc' }, take: 100 }));
}));

app.post('/api/visitors', authenticate, allowRoles('ADMIN', 'SECRETARY', 'SECURITY'), asyncHandler(async (req, res) => {
  const schema = z.object({
    name: z.string().min(2),
    phone: z.string().min(8),
    purpose: z.string().min(2),
    vehicleNo: z.string().optional().nullable(),
    flatId: z.string().min(1),
  });
  const d = schema.parse(req.body);

  const flat = await prisma.flat.findFirst({ where: { id: d.flatId, associationId: req.user.associationId } });
  if (!flat) return res.status(403).json({ error: 'Flat does not belong to your society' });

  res.status(201).json(await prisma.visitor.create({ data: { ...d, associationId: req.user.associationId } }));
}));

app.patch('/api/visitors/:id', authenticate, asyncHandler(async (req, res) => {
  const schema = z.object({ status: z.enum(['APPROVED', 'REJECTED', 'CHECKED_OUT']) });
  const { status } = schema.parse(req.body);

  const visitor = await prisma.visitor.findFirst({
    where: { id: req.params.id, associationId: req.user.associationId },
  });
  if (!visitor) return res.status(404).json({ error: 'Visitor entry not found' });

  const isGateOrAdmin = ['ADMIN', 'SECRETARY', 'SECURITY'].includes(req.user.role);
  const isFlatResident = req.user.flatId && req.user.flatId === visitor.flatId;

  if (status === 'CHECKED_OUT' && !isGateOrAdmin) {
    return res.status(403).json({ error: 'Only Security or Admin can mark check-out' });
  }
  if ((status === 'APPROVED' || status === 'REJECTED') && !isFlatResident && !['ADMIN', 'SECRETARY'].includes(req.user.role)) {
    return res.status(403).json({ error: 'Only the flat resident or Admin can approve/reject visitors' });
  }

  const allowedFrom = status === 'CHECKED_OUT' ? ['APPROVED'] : ['PENDING'];
  if (!allowedFrom.includes(visitor.status)) {
    return res.status(400).json({
      error: `Cannot change visitor status from ${visitor.status} to ${status}.`,
    });
  }

  const updated = await prisma.visitor.updateMany({
    where: { id: visitor.id, associationId: req.user.associationId, status: { in: allowedFrom } },
    data: { status, ...(status === 'CHECKED_OUT' && { checkOutAt: new Date() }) },
  });
  if (updated.count === 0) {
    return res.status(409).json({ error: 'Visitor status was already updated.' });
  }

  res.json(await prisma.visitor.findUnique({ where: { id: visitor.id } }));
}));

// ==========================
// AGM POLLS & DOCUMENT VAULT
// ==========================
app.get('/api/polls', authenticate, asyncHandler(async (req, res) => {
  const { associationId, flatId } = req.user;
  const polls = await prisma.poll.findMany({
    where: { associationId },
    include: { options: { include: { _count: { select: { votes: true } } } }, votes: true },
    orderBy: { createdAt: 'desc' },
  });
  const now = new Date();
  res.json(
    polls.map((p) => {
      const myVote = flatId ? p.votes.find((v) => v.flatId === flatId) : null;
      const isExpired = p.endsAt && now > new Date(p.endsAt);
      const effectiveStatus = p.status === 'ACTIVE' && isExpired ? 'CLOSED' : p.status;
      return {
        id: p.id, title: p.title, description: p.description, meetingType: p.meetingType,
        status: effectiveStatus, endsAt: p.endsAt, totalVotes: p.votes.length,
        myVoteOptionId: myVote?.optionId || null,
        options: p.options.map((o) => ({ id: o.id, label: o.label, voteCount: o._count.votes })),
      };
    })
  );
}));

app.post('/api/polls', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const schema = z.object({
    title: z.string().min(3),
    description: z.string().min(3),
    meetingType: z.enum(['AGM', 'COMMITTEE', 'GENERAL']).default('AGM'),
    options: z.array(z.string().min(1)).min(2),
    daysOpen: z.coerce.number().int().min(1).max(60).default(7),
  });
  const d = schema.parse(req.body);
  const poll = await prisma.poll.create({
    data: {
      title: d.title, description: d.description, meetingType: d.meetingType,
      endsAt: new Date(Date.now() + d.daysOpen * 86400000),
      associationId: req.user.associationId,
      options: { create: d.options.map((label) => ({ label })) },
    },
  });
  res.status(201).json(poll);
}));

app.post('/api/polls/:id/vote', authenticate, asyncHandler(async (req, res) => {
  const { optionId } = z.object({ optionId: z.string().min(1) }).parse(req.body);
  const { flatId, id: userId, role, associationId } = req.user;

  if (!flatId) return res.status(400).json({ error: 'Only Flat Owners linked to a flat can vote.' });
  if (role === 'TENANT') return res.status(403).json({ error: 'Under Association Bye-laws, only Flat Owners can vote in AGM Polls.' });

  const poll = await prisma.poll.findFirst({ where: { id: req.params.id, associationId } });
  if (!poll || poll.status !== 'ACTIVE') return res.status(400).json({ error: 'Poll not found or closed' });
  if (poll.endsAt && new Date() > new Date(poll.endsAt)) {
    await prisma.poll.update({ where: { id: poll.id }, data: { status: 'CLOSED' } }).catch(() => {});
    return res.status(400).json({ error: 'Voting period for this poll has ended.' });
  }

  const option = await prisma.pollOption.findFirst({ where: { id: optionId, pollId: poll.id } });
  if (!option) return res.status(400).json({ error: 'Invalid option for this poll' });

  const vote = await prisma.vote.create({ data: { pollId: poll.id, optionId, flatId, userId } });
  res.status(201).json(vote);
}));

app.patch('/api/polls/:id/close', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const poll = await prisma.poll.findFirst({ where: { id: req.params.id, associationId: req.user.associationId } });
  if (!poll) return res.status(404).json({ error: 'Poll not found' });
  res.json(await prisma.poll.update({ where: { id: poll.id }, data: { status: 'CLOSED' } }));
}));

app.get('/api/documents', authenticate, asyncHandler(async (req, res) => {
  const docs = await prisma.document.findMany({
    where: { associationId: req.user.associationId },
    select: { id: true, title: true, category: true, fileName: true, mimeType: true, externalUrl: true, uploadedBy: true, createdAt: true, fileData: true },
    orderBy: { createdAt: 'desc' },
  });
  res.json(docs.map(({ fileData, ...rest }) => ({ ...rest, hasFile: Boolean(fileData) })));
}));

app.post('/api/documents', authenticate, allowRoles(...MANAGER_ROLES, 'TREASURER'), asyncHandler(async (req, res) => {
  const schema = z.object({
    title: z.string().min(2),
    category: z.string().min(2),
    fileName: z.string().optional().nullable(),
    mimeType: z.string().optional().nullable(),
    fileData: z.string().optional().nullable(),
    externalUrl: z.string().url().optional().nullable().or(z.literal('')),
  });
  const d = schema.parse(req.body);
  if (d.fileData && d.fileData.length > 2200000) return res.status(400).json({ error: 'File must be under 1.5 MB' });

  const doc = await prisma.document.create({
    data: {
      title: d.title, category: d.category, fileName: d.fileName || null,
      mimeType: d.mimeType || null, fileData: d.fileData || null,
      externalUrl: d.externalUrl || null, uploadedBy: req.user.name,
      associationId: req.user.associationId,
    },
  });
  res.status(201).json({ id: doc.id, title: doc.title });
}));

app.get('/api/documents/:id/download', authenticate, asyncHandler(async (req, res) => {
  const doc = await prisma.document.findFirst({ where: { id: req.params.id, associationId: req.user.associationId } });
  if (!doc || !doc.fileData) return res.status(404).json({ error: 'File not found' });
  const base64Part = doc.fileData.includes(',') ? doc.fileData.split(',')[1] : doc.fileData;
  const fileBuf = Buffer.from(base64Part, 'base64');
  const safeFileName = String(doc.fileName || 'document').replace(/[^a-zA-Z0-9._-]/g, '_');
  const disposition = req.query.view === '1' ? 'inline' : 'attachment';
  res.setHeader('Content-Type', doc.mimeType || 'application/octet-stream');
  res.setHeader('Content-Length', fileBuf.length);
  res.setHeader('Content-Disposition', `${disposition}; filename="${safeFileName}"`);
  res.setHeader('Cache-Control', 'private, no-store');
  res.send(fileBuf);
}));

app.delete('/api/documents/:id', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const doc = await prisma.document.findFirst({ where: { id: req.params.id, associationId: req.user.associationId } });
  if (!doc) return res.status(404).json({ error: 'Document not found' });
  await prisma.document.delete({ where: { id: doc.id } });
  res.json({ deleted: true });
}));

// ==========================
// STAFF & VENDOR MANAGEMENT
// ==========================
app.get('/api/staff', authenticate, allowRoles(...ADMIN_ROLES), asyncHandler(async (req, res) => {
  res.json(await prisma.staff.findMany({ where: { associationId: req.user.associationId }, orderBy: { createdAt: 'desc' } }));
}));

app.post('/api/staff', authenticate, allowRoles(...MANAGER_ROLES, 'TREASURER'), asyncHandler(async (req, res) => {
  const schema = z.object({
    name: z.string().min(2),
    phone: z.string().min(8),
    role: z.string().min(2),
    monthlySalary: z.coerce.number().min(0),
    shift: z.string().optional().nullable(),
  });
  const d = schema.parse(req.body);
  res.status(201).json(await prisma.staff.create({ data: { ...d, associationId: req.user.associationId } }));
}));

app.delete('/api/staff/:id', authenticate, allowRoles(...MANAGER_ROLES), asyncHandler(async (req, res) => {
  const s = await prisma.staff.findFirst({ where: { id: req.params.id, associationId: req.user.associationId } });
  if (!s) return res.status(404).json({ error: 'Staff not found' });
  await prisma.staff.delete({ where: { id: s.id } });
  res.json({ deleted: true });
}));

app.get('/api/vendors', authenticate, allowRoles(...ADMIN_ROLES), asyncHandler(async (req, res) => {
  res.json(await prisma.vendor.findMany({ where: { associationId: req.user.associationId }, orderBy: { createdAt: 'desc' } }));
}));

app.post('/api/vendors', authenticate, allowRoles(...MANAGER_ROLES, 'TREASURER'), asyncHandler(async (req, res) => {
  const schema = z.object({
    companyName: z.string().min(2),
    serviceType: z.string().min(2),
    contactPerson: z.string().min(2),
    phone: z.string().min(8),
    amcAmount: z.coerce.number().min(0).default(0),
    contractEnd: z.string().optional().nullable(),
  });
  const d = schema.parse(req.body);
  res.status(201).json(
    await prisma.vendor.create({
      data: {
        ...d,
        contractEnd: d.contractEnd ? new Date(d.contractEnd) : null,
        associationId: req.user.associationId,
      },
    })
  );
}));

// ==========================
// MULTI-APARTMENT SUPER ADMIN PANEL
// ==========================
app.get('/api/superadmin/overview', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const societies = await prisma.association.findMany({
    include: { _count: { select: { flats: true, users: true, invoices: true } } },
    orderBy: { createdAt: 'desc' },
  });

  const enrichedSocieties = societies.map((a) => ({
    ...a,
    isDemo: isDemoAssociation(a),
  }));

  const realSocieties = enrichedSocieties.filter((a) => !a.isDemo);
  const totalFlats = realSocieties.reduce((s, a) => s + a._count.flats, 0);
  const activeSocieties = realSocieties.filter((a) => a.isActive).length;
  const monthlyMrr = realSocieties.filter((a) => a.isActive).reduce((s, a) => s + a.monthlySaasFee, 0);
  const newFeedbackCount = prisma.feedback ? await prisma.feedback.count({ where: { status: 'NEW' } }) : 0;
  const pendingRequestsCount = prisma.societyRequest ? await prisma.societyRequest.count({ where: { status: { in: ['PENDING', 'CONTACTED'] } } }) : 0;

  res.json({
    totalSocieties: realSocieties.length,
    activeSocieties,
    totalFlats,
    monthlyMrr,
    newFeedbackCount,
    pendingRequestsCount,
    smtpConfigured: isSmtpConfigured(),
    hasDemoSociety: enrichedSocieties.some((a) => a.isDemo),
    societies: enrichedSocieties,
  });
}));

app.post('/api/superadmin/seed-demo', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  if (isSeedingDemo) {
    return res.status(409).json({ error: 'Demo society creation is already in progress.' });
  }
  isSeedingDemo = true;
  try {
    const result = await createShowcaseDemoSociety();
    if (result.alreadyExists) {
      return res.status(409).json({ error: result.message || 'Showcase Demo Society (Emerald Heights Residency) already exists.' });
    }
    await logAudit(req, { action: 'SEED_DEMO_SOCIETY', entityType: 'Association', entityId: result.associationId, associationId: result.associationId });
    res.status(201).json({ message: 'Complete Showcase Demo Society created successfully!', ...result });
  } finally {
    isSeedingDemo = false;
  }
}));

app.get('/api/superadmin/society-requests', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  if (!prisma.societyRequest) return res.json([]);
  const list = await prisma.societyRequest.findMany({
    select: {
      id: true,
      societyName: true,
      shortCode: true,
      address: true,
      totalFlats: true,
      requesterName: true,
      requesterEmail: true,
      requesterPhone: true,
      upiId: true,
      notes: true,
      status: true,
      adminNotes: true,
      createdAssociationId: true,
      passwordHash: true,
      createdAt: true,
    },
    orderBy: { createdAt: 'desc' },
  });
  res.json(list.map(({ passwordHash, ...rest }) => ({ ...rest, hasSelfPassword: Boolean(passwordHash) })));
}));

app.post('/api/superadmin/society-requests/:id/email', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const schema = z.object({
    subject: z.string().trim().min(2).max(200),
    message: z.string().trim().min(5).max(3000),
    adminNotes: z.string().max(1000).optional().nullable(),
  });
  const d = schema.parse(req.body);
  const reqRecord = await prisma.societyRequest.findUnique({ where: { id: req.params.id } });
  if (!reqRecord) return res.status(404).json({ error: 'Onboarding request not found' });

  const mailResult = await sendEmailSafe({
    to: reqRecord.requesterEmail,
    subject: d.subject,
    text: d.message,
  });

  if (mailResult.sent) {
    await prisma.societyRequest.update({
      where: { id: reqRecord.id },
      data: {
        status: reqRecord.status === 'PENDING' ? 'CONTACTED' : reqRecord.status,
        adminNotes: d.adminNotes || `Official email sent: ${d.subject}`,
      },
    });
  }

  res.json(mailResult);
}));

app.post('/api/superadmin/society-requests/:id/approve', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const schema = z.object({
    name: z.string().trim().min(2).optional(),
    shortCode: z.string().trim().min(2).max(4).optional(),
    address: z.string().trim().min(3).optional(),
    upiId: z.string().trim().optional().nullable().or(z.literal('')),
    ratePerSqFt: z.coerce.number().positive().default(3.0),
    subscriptionPlan: z.enum(['FREE', 'PRO', 'ENTERPRISE']).default('PRO'),
    monthlySaasFee: z.coerce.number().min(0).default(2500),
    fallbackPassword: z.string().min(6).optional().or(z.literal('')),
    portalUrl: z.string().optional().nullable(),
  });
  const d = schema.parse(req.body || {});

  const reqRecord = await prisma.societyRequest.findUnique({ where: { id: req.params.id } });
  if (!reqRecord) return res.status(404).json({ error: 'Onboarding request not found' });
  if (reqRecord.status === 'APPROVED') return res.status(400).json({ error: 'This request is already approved' });

  const existingUser = await prisma.user.findUnique({ where: { email: reqRecord.requesterEmail } });
  if (existingUser) {
    return res.status(409).json({ error: `A user account with email ${reqRecord.requesterEmail} already exists.` });
  }

  let finalHash = reqRecord.passwordHash;
  let usedSelfPassword = true;
  let generatedPlainPwd = null;

  if (!finalHash) {
    usedSelfPassword = false;
    generatedPlainPwd = d.fallbackPassword && d.fallbackPassword.length >= 6
      ? d.fallbackPassword
      : `Welcome@${Math.floor(1000 + Math.random() * 9000)}`;
    finalHash = await bcrypt.hash(generatedPlainPwd, 12);
  }

  const finalSocName = (d.name || reqRecord.societyName).trim();
  const finalShortCode = (d.shortCode || reqRecord.shortCode || finalSocName.slice(0, 2)).toUpperCase();
  const finalAddress = (d.address || reqRecord.address).trim();
  const finalUpi = d.upiId !== undefined ? (d.upiId ? d.upiId.trim() : null) : reqRecord.upiId;

  const assoc = await prisma.$transaction(async (tx) => {
    const createdAssoc = await tx.association.create({
      data: {
        name: finalSocName,
        shortCode: finalShortCode,
        address: finalAddress,
        upiId: finalUpi,
        ratePerSqFt: d.ratePerSqFt,
        subscriptionPlan: d.subscriptionPlan,
        monthlySaasFee: d.monthlySaasFee,
        users: {
          create: {
            name: reqRecord.requesterName,
            email: reqRecord.requesterEmail,
            phone: reqRecord.requesterPhone,
            passwordHash: finalHash,
            role: 'ADMIN',
            mustChangePassword: !usedSelfPassword,
          },
        },
      },
    });

    await tx.societyRequest.update({
      where: { id: reqRecord.id },
      data: {
        status: 'APPROVED',
        createdAssociationId: createdAssoc.id,
        adminNotes: `Approved (${d.subscriptionPlan} - Rs.${d.monthlySaasFee}/mo)`,
      },
    });

    return createdAssoc;
  });

  await logAudit(req, {
    action: 'APPROVE_ONBOARD_SOCIETY',
    entityType: 'Association',
    entityId: assoc.id,
    details: `Approved ${assoc.name} (${reqRecord.requesterEmail})`,
    associationId: assoc.id,
  });

  const loginLink = d.portalUrl || '';
  const emailBody = usedSelfPassword
    ? `Hello ${reqRecord.requesterName},\n\nGreat news! Your society "${assoc.name}" has been approved and activated on NivasDesk.\n\n${loginLink ? `Portal Link: ${loginLink}\n` : ''}Login Email: ${reqRecord.requesterEmail}\nPassword: Use the password you set during registration.\n\nAfter logging in, you can add your Society UPI ID and manage flats/billing anytime from Society Settings.\n\nBest regards,\nNivasDesk Team`
    : `Hello ${reqRecord.requesterName},\n\nGreat news! Your society "${assoc.name}" has been approved and activated on NivasDesk.\n\n${loginLink ? `Portal Link: ${loginLink}\n` : ''}Login Email: ${reqRecord.requesterEmail}\nTemporary Password: ${generatedPlainPwd}\n\nPlease sign in and change your password.\n\nBest regards,\nNivasDesk Team`;

  const mailResult = await sendEmailSafe({
    to: reqRecord.requesterEmail,
    subject: `Approved: ${assoc.name} is now live on NivasDesk!`,
    text: emailBody,
  });

  res.status(201).json({
    association: assoc,
    adminEmail: reqRecord.requesterEmail,
    requesterName: reqRecord.requesterName,
    usedSelfPassword,
    temporaryPassword: generatedPlainPwd,
    emailSent: mailResult.sent,
    smtpConfigured: mailResult.smtpConfigured,
  });
}));

app.patch('/api/superadmin/society-requests/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const schema = z.object({
    status: z.enum(['PENDING', 'CONTACTED', 'APPROVED', 'REJECTED']).optional(),
    adminNotes: z.string().max(1000).optional().nullable(),
  });
  const d = schema.parse(req.body);
  const updated = await prisma.societyRequest.update({ where: { id: req.params.id }, data: d });
  res.json(updated);
}));

app.delete('/api/superadmin/society-requests/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  await prisma.societyRequest.delete({ where: { id: req.params.id } });
  res.json({ deleted: true });
}));

app.patch('/api/superadmin/societies/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const schema = z.object({
    name: z.string().min(2).optional(),
    shortCode: z.string().min(2).max(4).optional(),
    address: z.string().min(3).optional(),
    upiId: z.string().trim().optional().nullable().or(z.literal('')),
    bankAccountName: z.string().min(2).optional(),
    billingMode: z.enum(['PER_SQFT', 'FIXED']).optional(),
    ratePerSqFt: z.coerce.number().positive().optional(),
    fixedMonthlyFee: z.coerce.number().positive().optional(),
    lateFeeAmount: z.coerce.number().min(0).optional(),
    gstApplicable: z.boolean().optional(),
    isActive: z.boolean().optional(),
    subscriptionPlan: z.enum(['FREE', 'PRO', 'ENTERPRISE']).optional(),
    monthlySaasFee: z.coerce.number().min(0).optional(),
  });
  const parsed = schema.parse(req.body);
  const d = { ...parsed };
  if (d.shortCode) d.shortCode = d.shortCode.toUpperCase();
  if (d.upiId !== undefined) d.upiId = d.upiId ? d.upiId.trim() : null;

  const updated = await prisma.association.update({ where: { id: req.params.id }, data: d });
  await logAudit(req, { action: 'UPDATE_SOCIETY_SAAS', entityType: 'Association', entityId: updated.id, details: updated.name, associationId: updated.id });
  res.json(updated);
}));

app.post('/api/superadmin/impersonate/:associationId', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const assoc = await prisma.association.findUnique({ where: { id: req.params.associationId } });
  if (!assoc) return res.status(404).json({ error: 'Society not found' });

  const token = jwt.sign(
    {
      id: req.user.id,
      name: `${req.user.name} [Support]`,
      role: 'ADMIN',
      associationId: assoc.id,
      flatId: null,
      impersonatedBySuperAdmin: true,
    },
    JWT_SECRET,
    { expiresIn: '2h' }
  );
  await logAudit(req, { action: 'SUPERADMIN_IMPERSONATE', entityType: 'Association', entityId: assoc.id, associationId: assoc.id });
  res.json({
    token,
    user: { id: req.user.id, name: `${req.user.name} [Managing ${assoc.shortCode}]`, role: 'ADMIN', association: assoc },
  });
}));

app.delete('/api/superadmin/societies/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const assocId = req.params.id;
  const assoc = await prisma.association.findUnique({ where: { id: assocId } });
  if (!assoc) return res.status(404).json({ error: 'Society not found' });

  const isDemo = isDemoAssociation(assoc);

  await prisma.$transaction(async (tx) => {
    await tx.vote.deleteMany({
      where: {
        OR: [
          { poll: { associationId: assocId } },
          { user: { associationId: assocId } },
          { flat: { associationId: assocId } },
        ],
      },
    });
    await tx.pollOption.deleteMany({ where: { poll: { associationId: assocId } } });
    await tx.poll.deleteMany({ where: { associationId: assocId } });

    await tx.paymentClaim.deleteMany({ where: { associationId: assocId } });
    await tx.payment.deleteMany({ where: { associationId: assocId } });
    await tx.invoice.deleteMany({ where: { associationId: assocId } });

    await tx.complaint.deleteMany({ where: { associationId: assocId } });
    await tx.visitor.deleteMany({ where: { associationId: assocId } });

    if (tx.owner) await tx.owner.deleteMany({ where: { flat: { associationId: assocId } } });
    if (tx.resident) await tx.resident.deleteMany({ where: { flat: { associationId: assocId } } });

    await tx.flat.deleteMany({ where: { associationId: assocId } });
    await tx.expense.deleteMany({ where: { associationId: assocId } });
    await tx.journalEntry.deleteMany({ where: { associationId: assocId } });
    await tx.notice.deleteMany({ where: { associationId: assocId } });
    await tx.document.deleteMany({ where: { associationId: assocId } });
    await tx.staff.deleteMany({ where: { associationId: assocId } });
    await tx.vendor.deleteMany({ where: { associationId: assocId } });
    await tx.auditLog.deleteMany({ where: { associationId: assocId } });
    if (tx.feedback && isDemo) {
      await tx.feedback.deleteMany({ where: { associationId: assocId } });
    }
    await tx.user.deleteMany({ where: { associationId: assocId } });

    await tx.association.delete({ where: { id: assocId } });
  }, { maxWait: 10000, timeout: 30000 });

  await logAudit(req, {
    action: 'DELETE_SOCIETY',
    entityType: 'Association',
    entityId: assocId,
    details: `Deleted society: ${assoc.name} (${assoc.shortCode})`,
    associationId: null,
  });

  res.json({ deleted: true, name: assoc.name });
}));

app.get('/api/superadmin/users', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const users = await prisma.user.findMany({
    select: {
      id: true, name: true, email: true, phone: true, role: true,
      isActive: true, lastLoginAt: true, createdAt: true, associationId: true, flatId: true,
      association: { select: { id: true, name: true, shortCode: true, isDemo: true } },
      flat: { select: { flatNumber: true } },
    },
    orderBy: { createdAt: 'desc' },
  });
  res.json(users);
}));

app.patch('/api/superadmin/users/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const targetId = req.params.id;
  const target = await prisma.user.findUnique({ where: { id: targetId } });
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (target.role === 'SUPER_ADMIN' && target.id !== req.user.id) {
    return res.status(403).json({ error: 'Cannot edit another SUPER_ADMIN account.' });
  }

  const schema = z.object({
    name: z.string().min(2).optional(),
    email: z.string().email().optional(),
    phone: z.string().min(8).optional(),
    role: z.enum(['ADMIN', 'PRESIDENT', 'SECRETARY', 'TREASURER', 'ACCOUNTANT', 'SECURITY', 'OWNER', 'TENANT']).optional(),
    isActive: z.boolean().optional(),
    newPassword: z.string().min(6).optional().or(z.literal('')),
  });
  const d = schema.parse(req.body);

  const updateData = {};
  if (d.name) updateData.name = d.name.trim();
  if (d.email) updateData.email = d.email.toLowerCase().trim();
  if (d.phone) updateData.phone = d.phone.trim();
  if (d.role && target.role !== 'SUPER_ADMIN') updateData.role = d.role;
  if (typeof d.isActive === 'boolean' && target.id !== req.user.id) updateData.isActive = d.isActive;
  if (d.newPassword && d.newPassword.length >= 6) {
    updateData.passwordHash = await bcrypt.hash(d.newPassword, 12);
    updateData.mustChangePassword = false;
  }

  const updated = await prisma.user.update({
    where: { id: targetId },
    data: updateData,
    select: { id: true, name: true, email: true, phone: true, role: true, isActive: true },
  });

  await logAudit(req, {
    action: 'SUPERADMIN_EDIT_USER',
    entityType: 'User',
    entityId: targetId,
    details: `Edited ${updated.email}`,
    associationId: target.associationId || null,
  });
  res.json(updated);
}));

app.delete('/api/superadmin/users/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  const targetId = req.params.id;
  if (targetId === req.user.id) {
    return res.status(400).json({ error: 'You cannot delete your own Super Admin account.' });
  }

  const target = await prisma.user.findUnique({ where: { id: targetId } });
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (target.role === 'SUPER_ADMIN') {
    return res.status(403).json({ error: 'Cannot delete another SUPER_ADMIN account.' });
  }

  await prisma.$transaction(async (tx) => {
    await tx.vote.deleteMany({ where: { userId: targetId } });
    await tx.user.delete({ where: { id: targetId } });
  });

  await logAudit(req, {
    action: 'DELETE_USER',
    entityType: 'User',
    entityId: targetId,
    details: `Deleted ${target.role} (${target.email})`,
    associationId: target.associationId || null,
  });

  res.json({ deleted: true, email: target.email });
}));

// --- Super Admin Feedback Inbox ---
app.get('/api/superadmin/feedback', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  if (!prisma.feedback) return res.json([]);
  const list = await prisma.feedback.findMany({ orderBy: { createdAt: 'desc' } });
  res.json(list);
}));

app.patch('/api/superadmin/feedback/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  if (!prisma.feedback) return res.status(503).json({ error: 'Feedback model not configured.' });
  const schema = z.object({
    status: z.enum(['NEW', 'IN_REVIEW', 'PLANNED', 'COMPLETED']).optional(),
    adminReply: z.string().max(1000).optional().nullable(),
  });
  const d = schema.parse(req.body);
  const updated = await prisma.feedback.update({ where: { id: req.params.id }, data: d });
  res.json(updated);
}));

app.delete('/api/superadmin/feedback/:id', authenticate, allowRoles('SUPER_ADMIN'), asyncHandler(async (req, res) => {
  if (!prisma.feedback) return res.status(503).json({ error: 'Feedback model not configured.' });
  await prisma.feedback.delete({ where: { id: req.params.id } });
  res.json({ deleted: true });
}));

// ==========================
// REAL-TIME NOTIFICATION FEED
// ==========================
app.get('/api/notifications/feed', authenticate, asyncHandler(async (req, res) => {
  const { id: userId, role, associationId, flatId } = req.user;
  const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const since7d = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
  const items = [];

  if (role === 'SUPER_ADMIN') {
    if (prisma.societyRequest) {
      const requests = await prisma.societyRequest.findMany({
        where: { createdAt: { gte: since7d } },
        orderBy: { createdAt: 'desc' },
        take: 15,
      });
      for (const r of requests) {
        items.push({
          key: `soc-req:${r.id}:${r.status}`,
          title: 'New Society Onboarding Request',
          message: `${r.societyName} (${r.totalFlats} Flats) — ${r.requesterName} (${r.requesterEmail})`,
          tab: 'superadmin',
          soundType: r.status === 'PENDING' ? 'alert' : 'chime',
          urgent: r.status === 'PENDING',
          createdAt: r.createdAt,
        });
      }
    }
    if (prisma.feedback) {
      const feedbacks = await prisma.feedback.findMany({
        where: { createdAt: { gte: since7d } },
        orderBy: { createdAt: 'desc' },
        take: 15,
      });
      for (const f of feedbacks) {
        items.push({
          key: `fb-super:${f.id}:${f.status}`,
          title: 'New User Feedback',
          message: `${f.userName} (${f.associationName || 'Portal'}): ${f.subject}`,
          tab: 'superadmin',
          soundType: f.status === 'NEW' ? 'alert' : 'chime',
          urgent: f.status === 'NEW',
          createdAt: f.createdAt,
        });
      }
    }
    items.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    return res.json(items.slice(0, 20));
  }

  if (!associationId) return res.json([]);

  const isFinance = FINANCE_ROLES.includes(role);
  const isManager = MANAGER_ROLES.includes(role);
  const isSecurity = role === 'SECURITY';

  // 1. Notices
  const notices = await prisma.notice.findMany({
    where: { associationId, createdAt: { gte: since7d } },
    orderBy: { createdAt: 'desc' },
    take: 5,
  });
  for (const n of notices) {
    items.push({
      key: `notice:${n.id}`,
      title: `Notice: ${n.category}`,
      message: n.title,
      tab: 'notices',
      soundType: 'chime',
      urgent: false,
      createdAt: n.createdAt,
    });
  }

  // 2. Gate Visitors
  if (flatId) {
    const myPendingVisitors = await prisma.visitor.findMany({
      where: { associationId, flatId, status: 'PENDING', checkInAt: { gte: since24h } },
      include: { flat: true },
      orderBy: { checkInAt: 'desc' },
      take: 5,
    });
    for (const v of myPendingVisitors) {
      items.push({
        key: `visitor:${v.id}:PENDING`,
        title: `Gate Visitor Alert (${v.flat.flatNumber})`,
        message: `${v.name} (${v.purpose}) is waiting at the gate for approval.`,
        tab: 'visitors',
        soundType: 'alert',
        urgent: true,
        createdAt: v.checkInAt,
      });
    }
  }

  if (isSecurity || isManager) {
    const visitorUpdates = await prisma.visitor.findMany({
      where: { associationId, status: { in: ['APPROVED', 'REJECTED'] }, checkInAt: { gte: since24h } },
      include: { flat: true },
      orderBy: { checkInAt: 'desc' },
      take: 8,
    });
    for (const v of visitorUpdates) {
      items.push({
        key: `visitor:${v.id}:${v.status}`,
        title: `Visitor ${v.status} (${v.flat.flatNumber})`,
        message: `${v.name} (${v.purpose}) was ${v.status.toLowerCase()} by resident.`,
        tab: 'visitors',
        soundType: v.status === 'APPROVED' ? 'success' : 'alert',
        urgent: false,
        createdAt: v.checkInAt,
      });
    }
  }

  // 3. Payment Claims / UTR & Invoices
  if (isFinance) {
    const pendingClaims = await prisma.paymentClaim.findMany({
      where: { associationId, status: 'PENDING' },
      include: { flat: true },
      orderBy: { createdAt: 'desc' },
      take: 10,
    });
    for (const c of pendingClaims) {
      items.push({
        key: `claim-fin:${c.id}:PENDING`,
        title: `New Payment Verification (${c.flat.flatNumber})`,
        message: `Rs. ${c.amount} via ${c.mode} (Ref: ${c.utrNumber})`,
        tab: 'billing',
        soundType: 'alert',
        urgent: true,
        createdAt: c.createdAt,
      });
    }
  }

  if (flatId) {
    const myClaimUpdates = await prisma.paymentClaim.findMany({
      where: { associationId, flatId, status: { in: ['APPROVED', 'REJECTED'] }, createdAt: { gte: since7d } },
      orderBy: { createdAt: 'desc' },
      take: 5,
    });
    for (const c of myClaimUpdates) {
      items.push({
        key: `claim-own:${c.id}:${c.status}`,
        title: c.status === 'APPROVED' ? 'Payment Verified & Receipt Ready' : 'Payment Claim Rejected',
        message: `Ref ${c.utrNumber} (Rs. ${c.amount}) was ${c.status.toLowerCase()}.`,
        tab: 'billing',
        soundType: c.status === 'APPROVED' ? 'success' : 'alert',
        urgent: false,
        createdAt: c.verifiedAt || c.createdAt,
      });
    }

    const recentInvoices = await prisma.invoice.findMany({
      where: { associationId, flatId, status: { not: 'PAID' }, createdAt: { gte: since7d } },
      orderBy: { createdAt: 'desc' },
      take: 3,
    });
    for (const inv of recentInvoices) {
      items.push({
        key: `invoice:${inv.id}`,
        title: `Maintenance Bill Generated`,
        message: `${inv.invoiceNo} (${inv.billingMonth}) — Rs. ${inv.totalAmount}`,
        tab: 'billing',
        soundType: 'chime',
        urgent: false,
        createdAt: inv.createdAt,
      });
    }
  }

  // 4. Complaints
  if (isManager) {
    const openComplaints = await prisma.complaint.findMany({
      where: { associationId, status: 'OPEN', createdAt: { gte: since7d } },
      include: { flat: true },
      orderBy: { createdAt: 'desc' },
      take: 5,
    });
    for (const cmp of openComplaints) {
      items.push({
        key: `cmp-mgr:${cmp.id}:OPEN`,
        title: `New Ticket (${cmp.flat.flatNumber})`,
        message: `${cmp.category}: ${cmp.title}`,
        tab: 'complaints',
        soundType: 'chime',
        urgent: false,
        createdAt: cmp.createdAt,
      });
    }
  } else if (flatId) {
    const myCmpUpdates = await prisma.complaint.findMany({
      where: { associationId, flatId, status: { in: ['IN_PROGRESS', 'RESOLVED'] }, updatedAt: { gte: since7d } },
      orderBy: { updatedAt: 'desc' },
      take: 5,
    });
    for (const cmp of myCmpUpdates) {
      items.push({
        key: `cmp-own:${cmp.id}:${cmp.status}`,
        title: `Complaint ${cmp.status}`,
        message: `${cmp.ticketNo}: ${cmp.title}`,
        tab: 'complaints',
        soundType: cmp.status === 'RESOLVED' ? 'success' : 'chime',
        urgent: false,
        createdAt: cmp.updatedAt,
      });
    }
  }

  // 5. Active AGM Polls
  if (!isSecurity) {
    const polls = await prisma.poll.findMany({
      where: { associationId, status: 'ACTIVE', createdAt: { gte: since7d } },
      orderBy: { createdAt: 'desc' },
      take: 3,
    });
    for (const p of polls) {
      items.push({
        key: `poll:${p.id}`,
        title: `AGM / Society Poll Active`,
        message: p.title,
        tab: 'polls',
        soundType: 'chime',
        urgent: false,
        createdAt: p.createdAt,
      });
    }
  }

  // 6. Feedback Replies
  if (prisma.feedback) {
    const myFb = await prisma.feedback.findMany({
      where: { userId, updatedAt: { gte: since7d } },
      orderBy: { updatedAt: 'desc' },
      take: 5,
    });
    for (const fb of myFb) {
      if (fb.adminReply || fb.status !== 'NEW') {
        items.push({
          key: `fb-own:${fb.id}:${fb.status}:${fb.adminReply ? '1' : '0'}`,
          title: `Feedback Update: ${fb.status}`,
          message: fb.adminReply ? `${fb.subject} — ${fb.adminReply}` : fb.subject,
          tab: 'feedback',
          soundType: 'success',
          urgent: false,
          createdAt: fb.updatedAt,
        });
      }
    }
  }

  items.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  res.json(items.slice(0, 20));
}));

// ==========================
// GLOBAL ERROR HANDLER
// ==========================
app.use((err, req, res, next) => {
  if (err instanceof z.ZodError) {
    return res.status(400).json({ error: err.errors[0]?.message || 'Validation failed' });
  }
  if (err.code === 'P2002') {
    return res.status(409).json({ error: 'Duplicate entry: this record (e.g. Email, Flat No, or Ref/UTR) already exists.' });
  }
  if (err.code === 'P2003') {
    return res.status(409).json({ error: 'Cannot delete record due to linked data.' });
  }
  if (err.code === 'P2025') {
    return res.status(404).json({ error: 'Record not found.' });
  }
  if (err.status) {
    return res.status(err.status).json({ error: err.message });
  }
  console.error('Unhandled Error:', err);
  res.status(500).json({ error: IS_PROD ? 'Internal server error' : err.message });
});

// --- Start Server ---
bootstrapDatabase()
  .then(() => app.listen(PORT, () => console.log(`NivasDesk production server running on port ${PORT}`)))
  .catch((err) => {
    console.error('Startup failed:', err);
    process.exit(1);
  });
