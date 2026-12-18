require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();
const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-in-prod';

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// --- Middleware: JWT Auth & Role Guard ---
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

// --- Auto-Seed Initial Green Valley Residency Data ---
async function seedIfEmpty() {
  const count = await prisma.association.count();
  if (count > 0) return;

  const assoc = await prisma.association.create({
    data: {
      name: 'Green Valley Residency',
      upiId: 'greenvalley.rwa@sbi',
      ratePerSqFt: 3.0,
      gstApplicable: true,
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
        tower: f.tower,
        floor: f.floor,
        flatNumber: f.flatNumber,
        flatType: f.flatType,
        areaSqFt: f.areaSqFt,
        occupancyStatus: f.occupancyStatus,
        parkingSlot: f.parkingSlot,
        associationId: assoc.id,
        owners: { create: { name: f.owner, mobile: f.mobile, kycDocNo: 'PAN-VERIFIED' } },
        residents: f.occupancyStatus === 'OCCUPIED'
          ? { create: { name: f.tenant || f.owner, mobile: f.mobile, residentType: f.resType, familyCount: 3 } }
          : undefined,
      },
    });
    createdFlats.push(flat);
  }

  const hash = await bcrypt.hash('123456', 10);
  await prisma.user.createMany({
    data: [
      { name: 'Rajesh Gupta (Admin)', email: 'admin@greenvalley.in', phone: '9000000001', passwordHash: hash, role: 'ADMIN', associationId: assoc.id },
      { name: 'Rahul Sharma (A-101)', email: 'rahul@greenvalley.in', phone: '9876543210', passwordHash: hash, role: 'OWNER', associationId: assoc.id, flatId: createdFlats[0].id },
      { name: 'Ramesh Guard (Gate)', email: 'security@greenvalley.in', phone: '9000000002', passwordHash: hash, role: 'SECURITY', associationId: assoc.id },
    ],
  });

  // Sample Invoices + Double Entry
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
      gstAmount: 1512, totalAmount: 9912, paidAmount: 0, status: 'UNPAID', // >7500 => 18% GST on full amount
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

  console.log('Seeded Green Valley Residency demo data.');
}

// --- Auth Routes ---
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await prisma.user.findUnique({ where: { email }, include: { association: true, flat: true } });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid email or password' });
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

// --- Dashboard KPIs ---
app.get('/api/dashboard', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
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
  const pendingDues = totalBilled - totalCollected;
  const totalExpenses = expenses.reduce((s, e) => s + e.amount, 0);

  res.json({
    totalFlats,
    occupiedFlats,
    vacantFlats: totalFlats - occupiedFlats,
    totalBilled,
    totalCollected,
    pendingDues,
    totalExpenses,
    openComplaints,
    pendingVisitors,
    notices,
  });
});

// --- Flats, Owners & Residents ---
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
  } catch (err) {
    res.status(400).json({ error: 'Flat number already exists or invalid data' });
  }
});

// --- Maintenance Billing (With Indian GST ₹7,500 Rule + Double Entry) ---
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
  const { billingMonth, extraCharges = 0 } = req.body; // e.g., "2027-01"
  const { associationId } = req.user;

  const assoc = await prisma.association.findUnique({ where: { id: associationId } });
  const flats = await prisma.flat.findMany({ where: { associationId } });

  let createdCount = 0;
  for (const flat of flats) {
    const exists = await prisma.invoice.findFirst({ where: { flatId: flat.id, billingMonth } });
    if (exists) continue;

    const baseAmount = flat.areaSqFt * assoc.ratePerSqFt;
    const subTotal = baseAmount + Number(extraCharges);
    // Indian GST Rule: If turnover > 20L AND monthly flat maintenance > 7500, 18% GST applies on FULL amount
    const gstAmount = assoc.gstApplicable && subTotal > 7500 ? Math.round(subTotal * 0.18) : 0;
    const totalAmount = subTotal + gstAmount;
    const invoiceNo = `INV-${billingMonth.replace('-', '')}-${flat.flatNumber}`;

    await prisma.$transaction([
      prisma.invoice.create({
        data: {
          invoiceNo, billingMonth, baseAmount, extraCharges: Number(extraCharges),
          gstAmount, totalAmount, dueDate: new Date(Date.now() + 10 * 86400000),
          flatId: flat.id, associationId,
        },
      }),
      prisma.journalEntry.create({
        data: {
          description: `Monthly Maintenance Bill (${flat.flatNumber})`,
          debitAccount: `Accounts Receivable (${flat.flatNumber})`,
          creditAccount: gstAmount > 0 ? 'Maintenance Income + GST Payable' : 'Maintenance Income',
          amount: totalAmount,
          refType: 'INVOICE',
          associationId,
        },
      }),
    ]);
    createdCount++;
  }
  res.json({ message: `${createdCount} monthly invoices generated successfully.` });
});

// --- Payments & Instant Receipt ---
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
    prisma.invoice.update({
      where: { id: invoice.id },
      data: { paidAmount: newPaid, status: newStatus },
    }),
    prisma.journalEntry.create({
      data: {
        description: `Payment Received (${invoice.flat.flatNumber}) - ${receiptNo}`,
        debitAccount: mode === 'CASH' ? 'Cash in Hand' : 'SBI Association Bank A/c',
        creditAccount: `Accounts Receivable (${invoice.flat.flatNumber})`,
        amount: payAmount,
        refType: 'PAYMENT',
        associationId,
      },
    }),
  ]);
  res.status(201).json(payment);
});

// --- Accounting & Expenses ---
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
    prisma.expense.create({
      data: { category, vendorName, description, amount: expAmount, mode, associationId },
    }),
    prisma.journalEntry.create({
      data: {
        description: `Expense: ${category} (${vendorName})`,
        debitAccount: `${category} Expense`,
        creditAccount: mode === 'CASH' ? 'Cash in Hand' : 'SBI Association Bank A/c',
        amount: expAmount,
        refType: 'EXPENSE',
        associationId,
      },
    }),
  ]);
  res.status(201).json(expense);
});

// --- Complaints ---
app.get('/api/complaints', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = ['ADMIN', 'PRESIDENT'].includes(role) ? { associationId } : { associationId, flatId: flatId || 'none' };
  const list = await prisma.complaint.findMany({ where, include: { flat: true }, orderBy: { createdAt: 'desc' } });
  res.json(list);
});

app.post('/api/complaints', authenticate, async (req, res) => {
  const { category, title, description, priority, flatId } = req.body;
  const targetFlatId = req.user.flatId || flatId;
  if (!targetFlatId) return res.status(400).json({ error: 'Flat is required' });

  const cmp = await prisma.complaint.create({
    data: {
      ticketNo: `CMP-${Date.now().toString().slice(-4)}`,
      category, title, description, priority: priority || 'MEDIUM',
      flatId: targetFlatId, associationId: req.user.associationId,
    },
  });
  res.status(201).json(cmp);
});

app.patch('/api/complaints/:id', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  const { status, assignedTo } = req.body;
  const updated = await prisma.complaint.update({
    where: { id: req.params.id },
    data: { ...(status && { status }), ...(assignedTo && { assignedTo }) },
  });
  res.json(updated);
});

// --- Notices ---
app.get('/api/notices', authenticate, async (req, res) => {
  const notices = await prisma.notice.findMany({ where: { associationId: req.user.associationId }, orderBy: { createdAt: 'desc' } });
  res.json(notices);
});

app.post('/api/notices', authenticate, allowRoles('ADMIN', 'PRESIDENT'), async (req, res) => {
  const { title, category, message } = req.body;
  const notice = await prisma.notice.create({ data: { title, category, message, associationId: req.user.associationId } });
  res.status(201).json(notice);
});

// --- Security & Visitors ---
app.get('/api/visitors', authenticate, async (req, res) => {
  const { associationId, role, flatId } = req.user;
  const where = ['ADMIN', 'SECURITY'].includes(role) ? { associationId } : { associationId, flatId: flatId || 'none' };
  const visitors = await prisma.visitor.findMany({ where, include: { flat: true }, orderBy: { checkInAt: 'desc' } });
  res.json(visitors);
});

app.post('/api/visitors', authenticate, allowRoles('ADMIN', 'SECURITY'), async (req, res) => {
  const { name, phone, purpose, flatId } = req.body;
  const visitor = await prisma.visitor.create({
    data: { name, phone, purpose, flatId, associationId: req.user.associationId },
  });
  res.status(201).json(visitor);
});

app.patch('/api/visitors/:id', authenticate, async (req, res) => {
  const { status } = req.body; // APPROVED, REJECTED, CHECKED_OUT
  const updated = await prisma.visitor.update({
    where: { id: req.params.id },
    data: { status, ...(status === 'CHECKED_OUT' && { checkOutAt: new Date() }) },
  });
  res.json(updated);
});

// --- Start Server ---
seedIfEmpty()
  .then(() => {
    app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
  })
  .catch((err) => {
    console.error('Startup error:', err);
    process.exit(1);
  });
