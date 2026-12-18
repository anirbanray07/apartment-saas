require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const PDFDocument = require('pdfkit');
const QRCode = require('qrcode');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();
const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-prod';

app.use(cors());
app.use(express.json({ limit: '3mb' })); // Supports Document Vault uploads up to 1.5MB
app.use(express.static(path.join(__dirname, 'public')));

// --- Middleware ---
function authenticate(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    req.user = jwt.verify(header.split(' ')[1], JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function allowRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Access denied for your role' });
    }
    next();
  };
}

// --- Auto-Seed Base & Advanced Demo Data ---
async function seedIfEmpty() {
  const hash = await bcrypt.hash('123456', 10);

  // 1. Ensure SaaS Super Admin exists (even on existing DBs)
  const existingSuper = await prisma.user.findUnique({ where: { email: 'superadmin@saas.in' } });
  if (!existingSuper) {
    await prisma.user.create({
      data: {
        name: 'Anirban (SaaS Super Admin)',
        email: 'superadmin@saas.in',
        phone: '9999999999',
        passwordHash: hash,
        role: 'SUPER_ADMIN',
      },
    });
  }

  // 2. Seed Green Valley Residency if empty
  let assoc = await prisma.association.findFirst();
  if (!assoc) {
    assoc = await prisma.association.create({
      data: {
        name: 'Green Valley Residency',
        shortCode: 'GV',
        address: 'Sector 14, Salt Lake, Kolkata - 700091',
        upiId: 'greenvalley.rwa@sbi',
        ratePerSqFt: 3.0,
        gstApplicable: true,
        subscriptionPlan: 'PRO',
        monthlySaasFee: 2500,
      },
    });

    const flatData = [
      { tower: 'A', floor: 1, flatNumber: 'A-101', flatType: '2BHK', areaSqFt: 1000, occupancyStatus: 'OCCUPIED', parkingSlot: 'P-01', owner: 'Rahul Sharma', mobile: '9876543210', resType: 'OWNER_FAMILY' },
      { tower: 'A', floor: 1, flatNumber: 'A-102', flatType: '3BHK', areaSqFt: 1400, occupancyStatus: 'OCCUPIED', parkingSlot: 'P-02', owner: 'Amit Verma', mobile: '9876543211', resType: 'TENANT', tenant: 'Rohan Das' },
      { tower: 'A', floor: 2, flatNumber: 'A-201', flatType: '2BHK', areaSqFt: 950, occupancyStatus: 'OCCUPIED', parkingSlot: 'P-03', owner: 'Suman Sen', mobile: '9876543212', resType: 'OWNER_FAMILY' },
      { tower: 'B', floor: 1, flatNumber: 'B-101', flatType: '3BHK', areaSqFt: 2800, occupancyStatus: 'OCCUPIED', parkingSlot: 'P-04', owner: 'Priya Nair', mobile: '9876543213', resType: 'OWNER_FAMILY' },
      { tower: 'B', floor: 2, flatNumber: 'B-201', flatType: '1BHK', areaSqFt: 700, occupancyStatus: 'VACANT', parkingSlot: null, owner: 'Vikram Roy', mobile: '9876543214', resType: 'OWNER_FAMILY' },
    ];

    const createdFlats = [];
    for (const f of flatData) {
      const flat = await prisma.flat.create({
        data: {
          tower: f.tower, floor: f.floor, flatNumber: f.flatNumber, flatType: f.flatType,
          areaSqFt: f.areaSqFt, occupancyStatus: f.occupancyStatus, parkingSlot: f.parkingSlot,
          associationId: assoc.id,
          owners: { create: { name: f.owner, mobile: f.mobile, kycDocNo: 'PAN-VERIFIED' } },
          residents: f.occupancyStatus === 'OCCUPIED'
            ? { create: { name: f.tenant || f.owner, mobile: f.mobile, residentType: f.resType, familyCount: 3 } }
            : undefined,
        },
      });
      createdFlats.push(flat);
    }

    await prisma.user.createMany({
      data: [
        { name: 'Rajesh Gupta (Admin)', email: 'admin@greenvalley.in', phone: '9000000001', passwordHash: hash, role: 'ADMIN', associationId: assoc.id },
        { name: 'Rahul Sharma (A-101)', email: 'rahul@greenvalley.in', phone: '9876543210', passwordHash: hash, role: 'OWNER', associationId: assoc.id, flatId: createdFlats[0].id },
        { name: 'Ramesh Guard (Gate)', email: 'security@greenvalley.in', phone: '9000000002', passwordHash: hash, role: 'SECURITY', associationId: assoc.id },
      ],
    });

    const inv1 = await prisma.invoice.create({
      data: {
        invoiceNo: 'INV-202612-A101', billingMonth: '2026-12', baseAmount: 3000, extraCharges: 200,
        gstAmount: 0, totalAmount: 3200, paidAmount: 3200, status: 'PAID',
        dueDate: new Date('2026-12-10'), flatId: createdFlats[0].id, associationId: assoc.id,
      },
    });
    await prisma.invoice.create({
      data: {
        invoiceNo: 'INV-202612-B101', billingMonth: '2026-12', baseAmount: 8400, extraCharges: 0,
        gstAmount: 1512, totalAmount: 9912, paidAmount: 0, status: 'UNPAID',
        dueDate: new Date('2026-12-10'), flatId: createdFlats[3].id, associationId: assoc.id,
      },
    });

    await prisma.payment.create({
      data: {
        receiptNo: 'RCPT-1001', amount: 3200, mode: 'UPI', transactionId: 'UPI634892019',
        invoiceId: inv1.id, flatId: createdFlats[0].id, associationId: assoc.id,
      },
    });

    await prisma.expense.createMany({
      data: [
        { category: 'Security Salary', vendorName: 'Shield Security Services', description: 'Dec Guard Salary', amount: 45000, mode: 'BANK', associationId: assoc.id },
        { category: 'Lift Maintenance', vendorName: 'Otis India', description: 'Quarterly AMC', amount: 18500, mode: 'BANK', associationId: assoc.id },
      ],
    });

    await prisma.journalEntry.createMany({
      data: [
        { description: 'Monthly Bill A-101', debitAccount: 'Accounts Receivable (A-101)', creditAccount: 'Maintenance Income', amount: 3200, refType: 'INVOICE', associationId: assoc.id },
        { description: 'UPI Receipt A-101', debitAccount: 'SBI Association Bank A/c', creditAccount: 'Accounts Receivable (A-101)', amount: 3200, refType: 'PAYMENT', associationId: assoc.id },
        { description: 'Monthly Bill B-101 (+18% GST)', debitAccount: 'Accounts Receivable (B-101)', creditAccount: 'Maintenance + GST Payable', amount: 9912, refType: 'INVOICE', associationId: assoc.id },
        { description: 'Security Guard Salary', debitAccount: 'Security Salary Expense', creditAccount: 'SBI Association Bank A/c', amount: 45000, refType: 'EXPENSE', associationId: assoc.id },
      ],
    });

    await prisma.complaint.create({
      data: {
        ticketNo: 'CMP-101', category: 'Lift', title: 'Tower A Lift Light Flickering',
        description: '2nd floor lift LED needs replacement.', priority: 'HIGH', status: 'OPEN',
        assignedTo: 'Raju Electrician', flatId: createdFlats[0].id, associationId: assoc.id,
      },
    });

    await prisma.notice.createMany({
      data: [
        { title: 'Water Tank Cleaning', category: 'Maintenance', message: 'Overhead tank cleaning on Sunday 10 AM - 2 PM. Please store water.', associationId: assoc.id },
        { title: 'Annual General Meeting (AGM)', category: 'Meeting', message: 'AGM scheduled on 28th Dec at Clubhouse Hall at 11:00 AM.', associationId: assoc.id },
      ],
    });

    await prisma.visitor.create({
      data: { name: 'Amazon Delivery', phone: '9988776655', purpose: 'Delivery', status: 'PENDING', flatId: createdFlats[0].id, associationId: assoc.id },
    });

    // Seed a 2nd sample Society for Super Admin Demo
    const assoc2 = await prisma.association.create({
      data: {
        name: 'Skyline Heights RWA',
        shortCode: 'SH',
        address: 'New Town Action Area II, Kolkata',
        upiId: 'skyline.rwa@hdfcbank',
        ratePerSqFt: 3.5,
        gstApplicable: false,
        subscriptionPlan: 'ENTERPRISE',
        monthlySaasFee: 4500,
      },
    });
    await prisma.user.create({
      data: { name: 'Sandeep Bose (Skyline Admin)', email: 'admin@skyline.in', phone: '9111111111', passwordHash: hash, role: 'ADMIN', associationId: assoc2.id },
    });
  }

  // 3. Ensure sample AGM Poll & Documents exist for primary association
  const pollCount = await prisma.poll.count({ where: { associationId: assoc.id } });
  if (pollCount === 0) {
    await prisma.poll.create({
      data: {
        title: 'AGM Resolution: Solar Rooftop & Maintenance Rate Revision',
        description: 'Should we install common-area Solar Panels and revise maintenance from Rs.3.00 to Rs.3.50/sqft from April 2027?',
        meetingType: 'AGM',
        endsAt: new Date(Date.now() + 14 * 86400000),
        associationId: assoc.id,
        options: {
          create: [
            { label: 'Yes, Approve Proposal' },
            { label: 'No, Keep Current Rate' },
            { label: 'Abstain' },
          ],
        },
      },
    });
  }

  const docCount = await prisma.document.count({ where: { associationId: assoc.id } });
  if (docCount === 0) {
    await prisma.document.createMany({
      data: [
        { title: 'Association Registration & Model Bye-Laws', category: 'BYE_LAWS', externalUrl: 'https://www.mca.gov.in', uploadedBy: 'Secretary', associationId: assoc.id },
        { title: 'FY 2025-26 Certified Audit Report', category: 'AUDIT_REPORT', externalUrl: 'https://www.icai.org', uploadedBy: 'Treasurer', associationId: assoc.id },
      ],
    });
  }

  console.log('Database ready with Green Valley Residency & Super Admin.');
}

// --- Auth ---
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await prisma.user.findUnique({ where: { email }, include: { association: true, flat: true } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  if (user.association && !user.association.isActive) {
    return res.status(403).json({ error: 'This society subscription is currently suspended. Contact Super Admin.' });
  }
  const token = jwt.sign(
    { id: user.id, name: user.name, role: user.role, associationId: user.associationId, flatId: user.flatId },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
  res.json({
    token,
    user: { id: user.id, name: user.name, email: user.email, role: user.role, flatNumber: user.flat?.flatNumber, association: user.association },
  });
});

// --- Dashboard ---
app.get('/api/dashboard', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
  if (!associationId) return res.json({});
  const isStaffAdmin = ['ADMIN', 'PRESIDENT', 'TREASURER'].includes(role);

  const [totalFlats, occupiedFlats, invoices, expenses, openComplaints, notices, pendingVisitors] = await Promise.all([
    prisma.flat.count({ where: { associationId } }),
    prisma.flat.count({ where: { associationId, occupancyStatus: 'OCCUPIED' } }),
    prisma.invoice.findMany({ where: isStaffAdmin ? { associationId } : { associationId, flatId: flatId || 'none' } }),
    isStaffAdmin ? prisma.expense.findMany({ where: { associationId } }) : [],
    prisma.complaint.count({ where: isStaffAdmin ? { associationId, status: { not: 'RESOLVED' } } : { associationId, flatId: flatId || 'none', status: { not: 'RESOLVED' } } }),
    prisma.notice.findMany({ where: { associationId }, orderBy: { createdAt: 'desc' }, take: 5 }),
    prisma.visitor.count({ where: isStaffAdmin || role === 'SECURITY' ? { associationId, status: 'PENDING' } : { associationId, flatId: flatId || 'none', status: 'PENDING' } }),
  ]);

  const totalBilled = invoices.reduce((s, i) => s + i.totalAmount, 0);
  const totalCollected = invoices.reduce((s, i) => s + i.paidAmount, 0);

  res.json({
    totalFlats, occupiedFlats, vacantFlats: totalFlats - occupiedFlats,
    totalBilled, totalCollected, pendingDues: totalBilled - totalCollected,
    totalExpenses: expenses.reduce((s, e) => s + e.amount, 0),
    openComplaints, pendingVisitors, notices,
  });
});

// --- Flats ---
app.get('/api/flats', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = ['ADMIN', 'PRESIDENT', 'TREASURER', 'SECURITY'].includes(role)
    ? { associationId }
    : { associationId, id: flatId || 'none' };
  const flats = await prisma.flat.findMany({
    where,
    include: { owners: true, residents: { where: { isActive: true } } },
    orderBy: { flatNumber: 'asc' },
  });
  res.json(flats);
});

app.post('/api/flats', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  const { tower, floor, flatNumber, flatType, areaSqFt, occupancyStatus, parkingSlot, ownerName, ownerMobile, residentName, residentType } = req.body;
  try {
    const flat = await prisma.flat.create({
      data: {
        tower, floor: Number(floor), flatNumber, flatType, areaSqFt: Number(areaSqFt),
        occupancyStatus, parkingSlot, associationId: req.user.associationId,
        owners: { create: { name: ownerName, mobile: ownerMobile } },
        residents: occupancyStatus === 'OCCUPIED'
          ? { create: { name: residentName || ownerName, mobile: ownerMobile, residentType: residentType || 'OWNER_FAMILY' } }
          : undefined,
      },
      include: { owners: true, residents: true },
    });
    res.status(201).json(flat);
  } catch {
    res.status(400).json({ error: 'Flat number already exists or invalid data' });
  }
});

// --- Invoices & PDF Invoice ---
app.get('/api/invoices', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = ['ADMIN', 'PRESIDENT', 'TREASURER'].includes(role)
    ? { associationId }
    : { associationId, flatId: flatId || 'none' };
  const invoices = await prisma.invoice.findMany({
    where,
    include: { flat: { include: { owners: true } }, payments: true },
    orderBy: { createdAt: 'desc' },
  });
  res.json(invoices);
});

app.post('/api/invoices/generate', authenticate, allowRoles('ADMIN', 'TREASURER'), async (req, res) => {
  const { billingMonth, extraCharges = 0 } = req.body;
  const { associationId } = req.user;
  const assoc = await prisma.association.findUnique({ where: { id: associationId } });
  const flats = await prisma.flat.findMany({ where: { associationId } });

  let createdCount = 0;
  for (const flat of flats) {
    if (await prisma.invoice.findFirst({ where: { flatId: flat.id, billingMonth } })) continue;
    const baseAmount = flat.areaSqFt * assoc.ratePerSqFt;
    const subTotal = baseAmount + Number(extraCharges);
    const gstAmount = assoc.gstApplicable && subTotal > 7500 ? Math.round(subTotal * 0.18) : 0;
    const totalAmount = subTotal + gstAmount;

    await prisma.$transaction([
      prisma.invoice.create({
        data: {
          invoiceNo: `INV-${billingMonth.replace('-', '')}-${flat.flatNumber}`,
          billingMonth, baseAmount, extraCharges: Number(extraCharges), gstAmount, totalAmount,
          dueDate: new Date(Date.now() + 10 * 86400000), flatId: flat.id, associationId,
        },
      }),
      prisma.journalEntry.create({
        data: {
          description: `Monthly Maintenance Bill (${flat.flatNumber})`,
          debitAccount: `Accounts Receivable (${flat.flatNumber})`,
          creditAccount: gstAmount > 0 ? 'Maintenance Income + GST Payable' : 'Maintenance Income',
          amount: totalAmount, refType: 'INVOICE', associationId,
        },
      }),
    ]);
    createdCount++;
  }
  res.json({ message: `${createdCount} monthly invoices generated successfully.` });
});

// Download Branded PDF Invoice with Logo & UPI QR
app.get('/api/invoices/:id/pdf', authenticate, async (req, res) => {
  const invoice = await prisma.invoice.findUnique({
    where: { id: req.params.id },
    include: { association: true, flat: { include: { owners: true } } },
  });
  if (!invoice || invoice.associationId !== req.user.associationId) return res.status(404).json({ error: 'Not found' });
  if (!['ADMIN', 'PRESIDENT', 'TREASURER'].includes(req.user.role) && invoice.flatId !== req.user.flatId) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const assoc = invoice.association;
  const due = Math.max(0, invoice.totalAmount - invoice.paidAmount);
  const upiLink = `upi://pay?pa=${assoc.upiId}&pn=${encodeURIComponent(assoc.name)}&am=${due}&tn=${invoice.invoiceNo}&cu=INR`;
  const qrDataUrl = await QRCode.toDataURL(upiLink, { margin: 1, width: 140 });

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="Invoice-${invoice.invoiceNo}.pdf"`);

  const doc = new PDFDocument({ margin: 45, size: 'A4' });
  doc.pipe(res);

  // Header Banner + Vector Logo Badge
  doc.rect(45, 45, 505, 78).fill('#1e1b4b');
  doc.circle(85, 84, 24).fill('#4f46e5');
  doc.fillColor('#ffffff').fontSize(16).font('Helvetica-Bold').text(assoc.shortCode, 65, 76, { width: 40, align: 'center' });
  doc.fontSize(18).text(assoc.name, 122, 62);
  doc.fontSize(9).font('Helvetica').fillColor('#c7d2fe').text(assoc.address, 122, 85);
  doc.text(`UPI ID: ${assoc.upiId}`, 122, 99);
  doc.fillColor('#ffffff').fontSize(14).font('Helvetica-Bold').text('MAINTENANCE INVOICE', 340, 74, { align: 'right', width: 190 });

  // Meta Info
  doc.fillColor('#1e293b').fontSize(10).font('Helvetica-Bold');
  doc.text('Billed To:', 45, 145);
  doc.font('Helvetica').text(`Owner: ${invoice.flat.owners[0]?.name || 'Flat Owner'}`, 45, 160);
  doc.text(`Flat No: ${invoice.flat.flatNumber} (Tower ${invoice.flat.tower}, ${invoice.flat.areaSqFt} sqft)`, 45, 175);
  doc.text(`Mobile: ${invoice.flat.owners[0]?.mobile || '-'}`, 45, 190);

  doc.font('Helvetica-Bold').text(`Invoice No: ${invoice.invoiceNo}`, 350, 145, { align: 'right', width: 200 });
  doc.font('Helvetica').text(`Billing Month: ${invoice.billingMonth}`, 350, 160, { align: 'right', width: 200 });
  doc.text(`Due Date: ${new Date(invoice.dueDate).toLocaleDateString('en-IN')}`, 350, 175, { align: 'right', width: 200 });
  doc.font('Helvetica-Bold').fillColor(due === 0 ? '#059669' : '#e11d48').text(`Status: ${invoice.status}`, 350, 190, { align: 'right', width: 200 });

  // Charges Table
  let y = 230;
  doc.rect(45, y, 505, 24).fill('#f1f5f9');
  doc.fillColor('#334155').fontSize(10).font('Helvetica-Bold');
  doc.text('Description', 55, y + 7);
  doc.text('Amount (INR)', 430, y + 7, { width: 110, align: 'right' });

  const rows = [
    [`Monthly Maintenance (${invoice.flat.areaSqFt} sqft x Rs. ${assoc.ratePerSqFt})`, invoice.baseAmount],
    ['Additional / Parking / Generator Charges', invoice.extraCharges],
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
  doc.text('Total Invoice Amount:', 300, y);
  doc.text(`Rs. ${invoice.totalAmount.toLocaleString('en-IN')}`, 430, y, { width: 110, align: 'right' });
  y += 20;
  doc.fillColor('#059669').text('Amount Paid:', 300, y);
  doc.text(`Rs. ${invoice.paidAmount.toLocaleString('en-IN')}`, 430, y, { width: 110, align: 'right' });
  y += 20;
  doc.fillColor(due > 0 ? '#e11d48' : '#059669').fontSize(13).text('Balance Payable:', 300, y);
  doc.text(`Rs. ${due.toLocaleString('en-IN')}`, 430, y, { width: 110, align: 'right' });

  // QR Section
  y += 50;
  doc.rect(45, y, 505, 125).strokeColor('#cbd5e1').stroke();
  if (due > 0) {
    doc.image(Buffer.from(qrDataUrl.split(',')[1], 'base64'), 60, y + 12, { width: 100 });
    doc.fillColor('#1e293b').fontSize(11).font('Helvetica-Bold').text('Scan & Pay via any UPI App', 175, y + 25);
    doc.fontSize(9).font('Helvetica').fillColor('#475569');
    doc.text(`GPay / PhonePe / Paytm / BHIM supported`, 175, y + 45);
    doc.text(`UPI ID: ${assoc.upiId}`, 175, y + 60);
    doc.text(`Amount: Rs. ${due.toLocaleString('en-IN')}`, 175, y + 75);
  } else {
    doc.fillColor('#059669').fontSize(16).font('Helvetica-Bold').text('PAID IN FULL', 60, y + 45);
    doc.fontSize(10).font('Helvetica').fillColor('#475569').text('Thank you for your timely maintenance payment.', 60, y + 70);
  }

  doc.fontSize(8).fillColor('#94a3b8').text('Computer-generated invoice. No physical signature required.', 45, 760, { align: 'center', width: 505 });
  doc.end();
});

// --- Payments & PDF Receipt ---
app.post('/api/payments', authenticate, async (req, res) => {
  const { invoiceId, amount, mode, transactionId } = req.body;
  const { associationId, role, flatId } = req.user;

  const invoice = await prisma.invoice.findUnique({ where: { id: invoiceId }, include: { flat: true } });
  if (!invoice || invoice.associationId !== associationId) return res.status(404).json({ error: 'Invoice not found' });
  if (!['ADMIN', 'TREASURER'].includes(role) && invoice.flatId !== flatId) {
    return res.status(403).json({ error: 'You can only pay for your own flat' });
  }

  const payAmount = Number(amount);
  const newPaid = invoice.paidAmount + payAmount;
  const newStatus = newPaid >= invoice.totalAmount ? 'PAID' : 'PARTIAL';
  const receiptNo = `RCPT-${Date.now().toString().slice(-6)}`;

  const [payment] = await prisma.$transaction([
    prisma.payment.create({
      data: {
        receiptNo, amount: payAmount, mode, transactionId: transactionId || `TXN-${Date.now().toString().slice(-5)}`,
        invoiceId: invoice.id, flatId: invoice.flatId, associationId,
      },
    }),
    prisma.invoice.update({ where: { id: invoice.id }, data: { paidAmount: newPaid, status: newStatus } }),
    prisma.journalEntry.create({
      data: {
        description: `Payment Received (${invoice.flat.flatNumber}) - ${receiptNo}`,
        debitAccount: mode === 'CASH' ? 'Cash in Hand' : 'SBI Association Bank A/c',
        creditAccount: `Accounts Receivable (${invoice.flat.flatNumber})`,
        amount: payAmount, refType: 'PAYMENT', associationId,
      },
    }),
  ]);
  res.status(201).json(payment);
});

app.get('/api/payments/:id/pdf', authenticate, async (req, res) => {
  const payment = await prisma.payment.findUnique({
    where: { id: req.params.id },
    include: { association: true, invoice: true, flat: { include: { owners: true } } },
  });
  if (!payment || payment.associationId !== req.user.associationId) return res.status(404).json({ error: 'Not found' });
  if (!['ADMIN', 'PRESIDENT', 'TREASURER'].includes(req.user.role) && payment.flatId !== req.user.flatId) {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const assoc = payment.association;
  const verifyPayload = `VERIFIED|${assoc.name}|${payment.receiptNo}|FLAT:${payment.flat.flatNumber}|AMT:Rs.${payment.amount}|TXN:${payment.transactionId || 'NA'}`;
  const qrDataUrl = await QRCode.toDataURL(verifyPayload, { margin: 1, width: 120 });

  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="Receipt-${payment.receiptNo}.pdf"`);

  const doc = new PDFDocument({ margin: 45, size: 'A5', layout: 'landscape' });
  doc.pipe(res);

  doc.rect(35, 35, 525, 65).fill('#064e3b');
  doc.circle(72, 67, 20).fill('#10b981');
  doc.fillColor('#ffffff').fontSize(13).font('Helvetica-Bold').text(assoc.shortCode, 54, 61, { width: 36, align: 'center' });
  doc.fontSize(16).text(assoc.name, 105, 48);
  doc.fontSize(8).font('Helvetica').fillColor('#a7f3d0').text(assoc.address, 105, 68);
  doc.fillColor('#ffffff').fontSize(13).font('Helvetica-Bold').text('PAYMENT RECEIPT', 360, 58, { align: 'right', width: 185 });

  doc.fillColor('#1e293b').fontSize(10).font('Helvetica-Bold');
  doc.text(`Receipt No: ${payment.receiptNo}`, 45, 120);
  doc.text(`Date: ${new Date(payment.paidAt).toLocaleDateString('en-IN')}`, 360, 120, { align: 'right', width: 190 });

  doc.font('Helvetica').fontSize(10);
  doc.text(`Received with thanks from: ${payment.flat.owners[0]?.name || 'Member'} (Flat ${payment.flat.flatNumber})`, 45, 150);
  doc.text(`Against Invoice: ${payment.invoice.invoiceNo} (${payment.invoice.billingMonth})`, 45, 170);
  doc.text(`Payment Mode: ${payment.mode}   |   Transaction Ref: ${payment.transactionId || '-'}`, 45, 190);

  doc.rect(45, 220, 320, 50).fill('#ecfdf5');
  doc.fillColor('#065f46').fontSize(14).font('Helvetica-Bold').text(`Amount Received: Rs. ${payment.amount.toLocaleString('en-IN')}`, 60, 238);

  doc.image(Buffer.from(qrDataUrl.split(',')[1], 'base64'), 445, 185, { width: 95 });
  doc.fillColor('#64748b').fontSize(7).font('Helvetica').text('Scan to Verify Receipt', 445, 285, { width: 95, align: 'center' });

  doc.fontSize(8).fillColor('#94a3b8').text('Authorized Digital Receipt — Valid without signature', 45, 345);
  doc.end();
});

// --- Accounting ---
app.get('/api/accounting', authenticate, allowRoles('ADMIN', 'PRESIDENT', 'TREASURER'), async (req, res) => {
  const { associationId } = req.user;
  const [expenses, journals] = await Promise.all([
    prisma.expense.findMany({ where: { associationId }, orderBy: { expenseDate: 'desc' } }),
    prisma.journalEntry.findMany({ where: { associationId }, orderBy: { date: 'desc' }, take: 50 }),
  ]);
  res.json({ expenses, journals });
});

app.post('/api/expenses', authenticate, allowRoles('ADMIN', 'TREASURER'), async (req, res) => {
  const { category, vendorName, description, amount, mode } = req.body;
  const { associationId } = req.user;
  const expAmount = Number(amount);

  const [expense] = await prisma.$transaction([
    prisma.expense.create({ data: { category, vendorName, description, amount: expAmount, mode, associationId } }),
    prisma.journalEntry.create({
      data: {
        description: `Expense: ${category} (${vendorName})`,
        debitAccount: `${category} Expense`,
        creditAccount: mode === 'CASH' ? 'Cash in Hand' : 'SBI Association Bank A/c',
        amount: expAmount, refType: 'EXPENSE', associationId,
      },
    }),
  ]);
  res.status(201).json(expense);
});

// --- Complaints, Notices, Visitors ---
app.get('/api/complaints', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = ['ADMIN', 'PRESIDENT'].includes(role) ? { associationId } : { associationId, flatId: flatId || 'none' };
  res.json(await prisma.complaint.findMany({ where, include: { flat: true }, orderBy: { createdAt: 'desc' } }));
});

app.post('/api/complaints', authenticate, async (req, res) => {
  const { category, title, description, priority, flatId } = req.body;
  const targetFlatId = req.user.flatId || flatId;
  if (!targetFlatId) return res.status(400).json({ error: 'Flat is required' });
  res.status(201).json(await prisma.complaint.create({
    data: { ticketNo: `CMP-${Date.now().toString().slice(-4)}`, category, title, description, priority: priority || 'MEDIUM', flatId: targetFlatId, associationId: req.user.associationId },
  }));
});

app.patch('/api/complaints/:id', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  const { status, assignedTo } = req.body;
  res.json(await prisma.complaint.update({ where: { id: req.params.id }, data: { ...(status && { status }), ...(assignedTo && { assignedTo }) } }));
});

app.get('/api/notices', authenticate, async (req, res) => {
  res.json(await prisma.notice.findMany({ where: { associationId: req.user.associationId }, orderBy: { createdAt: 'desc' } }));
});

app.post('/api/notices', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  const { title, category, message } = req.body;
  res.status(201).json(await prisma.notice.create({ data: { title, category, message, associationId: req.user.associationId } }));
});

app.get('/api/visitors', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = ['ADMIN', 'SECURITY'].includes(role) ? { associationId } : { associationId, flatId: flatId || 'none' };
  res.json(await prisma.visitor.findMany({ where, include: { flat: true }, orderBy: { checkInAt: 'desc' } }));
});

app.post('/api/visitors', authenticate, allowRoles('ADMIN', 'SECURITY'), async (req, res) => {
  const { name, phone, purpose, flatId } = req.body;
  res.status(201).json(await prisma.visitor.create({ data: { name, phone, purpose, flatId, associationId: req.user.associationId } }));
});

app.patch('/api/visitors/:id', authenticate, async (req, res) => {
  const { status } = req.body;
  res.json(await prisma.visitor.update({ where: { id: req.params.id }, data: { status, ...(status === 'CHECKED_OUT' && { checkOutAt: new Date() }) } }));
});

// --- AGM Online Voting & Poll System (1 Flat = 1 Vote Bye-law) ---
app.get('/api/polls', authenticate, async (req, res) => {
  const { associationId, flatId } = req.user;
  const polls = await prisma.poll.findMany({
    where: { associationId },
    include: { options: { include: { _count: { select: { votes: true } } } }, votes: true },
    orderBy: { createdAt: 'desc' },
  });
  const formatted = polls.map((p) => {
    const myVote = flatId ? p.votes.find((v) => v.flatId === flatId) : null;
    return {
      id: p.id, title: p.title, description: p.description, meetingType: p.meetingType,
      status: p.status, endsAt: p.endsAt, totalVotes: p.votes.length,
      myVoteOptionId: myVote?.optionId || null,
      options: p.options.map((o) => ({ id: o.id, label: o.label, voteCount: o._count.votes })),
    };
  });
  res.json(formatted);
});

app.post('/api/polls', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  const { title, description, meetingType, options, daysOpen = 7 } = req.body;
  if (!Array.isArray(options) || options.length < 2) return res.status(400).json({ error: 'At least 2 options required' });
  const poll = await prisma.poll.create({
    data: {
      title, description, meetingType: meetingType || 'AGM',
      endsAt: new Date(Date.now() + Number(daysOpen) * 86400000),
      associationId: req.user.associationId,
      options: { create: options.map((label) => ({ label })) },
    },
  });
  res.status(201).json(poll);
});

app.post('/api/polls/:id/vote', authenticate, async (req, res) => {
  const { optionId } = req.body;
  const { flatId, id: userId, role } = req.user;
  if (!flatId) return res.status(400).json({ error: 'Only Flat Owners/Members linked to a flat can cast a vote.' });
  if (role === 'TENANT') return res.status(403).json({ error: 'Under RWA Bye-laws, only Flat Owners can vote in AGM Polls.' });

  const poll = await prisma.poll.findUnique({ where: { id: req.params.id } });
  if (!poll || poll.status !== 'ACTIVE') return res.status(400).json({ error: 'Poll is closed' });

  try {
    const vote = await prisma.vote.create({ data: { pollId: poll.id, optionId, flatId, userId } });
    res.status(201).json(vote);
  } catch {
    res.status(400).json({ error: 'Your flat has already voted in this poll (1 Flat = 1 Vote).' });
  }
});

app.patch('/api/polls/:id/close', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  res.json(await prisma.poll.update({ where: { id: req.params.id }, data: { status: 'CLOSED' } }));
});

// --- Document Vault ---
app.get('/api/documents', authenticate, async (req, res) => {
  const docs = await prisma.document.findMany({
    where: { associationId: req.user.associationId },
    select: { id: true, title: true, category: true, fileName: true, mimeType: true, externalUrl: true, uploadedBy: true, createdAt: true, fileData: true },
    orderBy: { createdAt: 'desc' },
  });
  res.json(docs.map(({ fileData, ...rest }) => ({ ...rest, hasFile: Boolean(fileData) })));
});

app.post('/api/documents', authenticate, allowRoles('ADMIN', 'PRESIDENT', 'TREASURER'), async (req, res) => {
  const { title, category, fileName, mimeType, fileData, externalUrl } = req.body;
  if (fileData && fileData.length > 2200000) return res.status(400).json({ error: 'File must be under 1.5 MB' });
  const doc = await prisma.document.create({
    data: {
      title, category, fileName, mimeType, fileData, externalUrl,
      uploadedBy: req.user.name, associationId: req.user.associationId,
    },
  });
  res.status(201).json({ id: doc.id, title: doc.title });
});

app.get('/api/documents/:id/download', authenticate, async (req, res) => {
  const doc = await prisma.document.findUnique({ where: { id: req.params.id } });
  if (!doc || doc.associationId !== req.user.associationId || !doc.fileData) return res.status(404).json({ error: 'File not found' });
  const base64Part = doc.fileData.includes(',') ? doc.fileData.split(',')[1] : doc.fileData;
  const buffer = Buffer.from(base64Part, 'base64');
  res.setHeader('Content-Type', doc.mimeType || 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${doc.fileName || 'document'}"`);
  res.send(buffer);
});

app.delete('/api/documents/:id', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  await prisma.document.delete({ where: { id: req.params.id } });
  res.json({ deleted: true });
});

// --- Multi-Apartment Super Admin Panel ---
app.get('/api/superadmin/overview', authenticate, allowRoles('SUPER_ADMIN'), async (req, res) => {
  const societies = await prisma.association.findMany({
    include: { _count: { select: { flats: true, users: true, invoices: true } } },
    orderBy: { createdAt: 'desc' },
  });
  const totalFlats = societies.reduce((s, a) => s + a._count.flats, 0);
  const activeCount = societies.filter((a) => a.isActive).length;
  const monthlyMrr = societies.filter((a) => a.isActive).reduce((s, a) => s + a.monthlySaasFee, 0);
  res.json({ totalSocieties: societies.length, activeSocieties: activeCount, totalFlats, monthlyMrr, societies });
});

app.post('/api/superadmin/societies', authenticate, allowRoles('SUPER_ADMIN'), async (req, res) => {
  const { name, shortCode, address, upiId, ratePerSqFt, subscriptionPlan, monthlySaasFee, adminName, adminEmail, adminPhone, adminPassword } = req.body;
  try {
    const hash = await bcrypt.hash(adminPassword || '123456', 10);
    const assoc = await prisma.association.create({
      data: {
        name, shortCode: (shortCode || name.slice(0, 2)).toUpperCase(), address, upiId,
        ratePerSqFt: Number(ratePerSqFt || 3), subscriptionPlan: subscriptionPlan || 'PRO',
        monthlySaasFee: Number(monthlySaasFee || 2500),
        users: {
          create: { name: adminName, email: adminEmail, phone: adminPhone, passwordHash: hash, role: 'ADMIN' },
        },
      },
    });
    res.status(201).json(assoc);
  } catch {
    res.status(400).json({ error: 'Admin email already exists or invalid data' });
  }
});

app.patch('/api/superadmin/societies/:id', authenticate, allowRoles('SUPER_ADMIN'), async (req, res) => {
  const { isActive, subscriptionPlan, monthlySaasFee } = req.body;
  const updated = await prisma.association.update({
    where: { id: req.params.id },
    data: {
      ...(typeof isActive === 'boolean' && { isActive }),
      ...(subscriptionPlan && { subscriptionPlan }),
      ...(monthlySaasFee !== undefined && { monthlySaasFee: Number(monthlySaasFee) }),
    },
  });
  res.json(updated);
});

// 1-Click Switch into any Society Dashboard as Admin
app.post('/api/superadmin/impersonate/:associationId', authenticate, allowRoles('SUPER_ADMIN'), async (req, res) => {
  const assoc = await prisma.association.findUnique({ where: { id: req.params.associationId } });
  if (!assoc) return res.status(404).json({ error: 'Society not found' });

  const token = jwt.sign(
    { id: req.user.id, name: `${req.user.name} [Support]`, role: 'ADMIN', associationId: assoc.id, flatId: null },
    JWT_SECRET,
    { expiresIn: '2h' }
  );
  res.json({
    token,
    user: { id: req.user.id, name: `${req.user.name} [Managing ${assoc.shortCode}]`, role: 'ADMIN', association: assoc },
  });
});

// --- Start ---
seedIfEmpty()
  .then(() => app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`)))
  .catch((err) => { console.error(err); process.exit(1); });
