const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const session = require('express-session');
const cors = require('cors');

const app = express();
const PORT = 5000;

// --- 1. Middleware ---
app.use(express.json());

app.use(cors({
    origin: 'http://localhost:3000', 
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    credentials: true 
}));

app.use(session({
    secret: 'sms_inventory_secret_key', 
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: false, 
        httpOnly: true,
        maxAge: 1000 * 60 * 60 * 24 
    }
}));

const isAuthenticated = (req, res, next) => {
    if (req.session.user) {
        return next();
    }
    return res.status(401).json({ message: 'Unauthorized. Please log in first.' });
};

// --- 2. Database Connection ---
const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',         
    password: '', 
    database: 'sms'
});

db.connect((err) => {
    if (err) {
        console.error('⚠️ Database connection failure detected: ' + err.stack);
        return;
    }
    console.log('✅ Connected to the MySQL database "sms" successfully.');
});

// ==========================================
// --- 3. AUTHENTICATION APIS ---
// ==========================================

app.post('/api/createaccount', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ message: 'Username and password fields are mandatory.' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const sql = 'INSERT INTO user (username, password) VALUES (?, ?)';
        
        db.query(sql, [username, hashedPassword], (err, result) => {
            if (err) {
                // Critical system logging: displays table issues, column typos, etc.
                console.error("❌ SQL REGISTRATION ERROR:", err);

                if (err.code === 'ER_DUP_ENTRY') {
                    return res.status(400).json({ message: 'Username already exists within the cluster.' });
                }
                return res.status(500).json({ error: err.message });
            }
            res.status(201).json({ message: 'User created successfully!', userId: result.insertId });
        });
    } catch (error) {
        console.error("❌ ENCRYPTION RUNTIME EXCEPTION:", error);
        res.status(500).json({ message: 'System cryptography fault encountered.', details: error.message });
    }
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ message: 'Username and password fields are mandatory.' });
    }

    const sql = 'SELECT * FROM user WHERE username = ?';
    db.query(sql, [username], async (err, results) => {
        if (err) {
            console.error("❌ SQL LOGIN LOOKUP FAULT:", err);
            return res.status(500).json({ error: err.message });
        }
        if (results.length === 0) return res.status(401).json({ message: 'Invalid validation credentials provided.' });

        const user = results[0];
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(401).json({ message: 'Invalid validation credentials provided.' });

        req.session.user = { id: user.userid, username: user.username };
        res.status(200).json({ message: 'Login verification completed successfully.', user: req.session.user });
    });
});

app.post('/api/logout', (req, res) => {
    if (!req.session.user) return res.status(400).json({ message: 'No active session pipeline exists.' });

    req.session.destroy((err) => {
        if (err) return res.status(500).json({ message: 'Session destructive routine fault.' });
        res.clearCookie('connect.sid');
        res.status(200).json({ message: 'Logged out cleanly.' });
    });
});

// ==========================================
// --- 4. CRUD OPERATIONS: PRODUCT ---
// ==========================================

app.post('/api/products', isAuthenticated, (req, res) => {
    const { productCode, productName, category, quantityInStock, unitPrice, supplierName, dateReceived } = req.body;
    const sql = 'INSERT INTO Product (productCode, productName, category, quantityInStock, unitPrice, supplierName, dateReceived) VALUES (?, ?, ?, ?, ?, ?, ?)';
    
    db.query(sql, [productCode, productName, category, quantityInStock, unitPrice, supplierName, dateReceived], (err, result) => {
        if (err) {
            console.error("❌ PRODUCT CREATION FAULT:", err);
            return res.status(500).json({ error: err.message });
        }
        res.status(201).json({ message: 'Product item parsed successfully.' });
    });
});

app.get('/api/products', isAuthenticated, (req, res) => {
    db.query('SELECT * FROM Product', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json(results);
    });
});

app.put('/api/products/:id', isAuthenticated, (req, res) => {
    const { productName, category, quantityInStock, unitPrice, supplierName, dateReceived } = req.body;
    const sql = 'UPDATE Product SET productName = ?, category = ?, quantityInStock = ?, unitPrice = ?, supplierName = ?, dateReceived = ? WHERE productCode = ?';
    
    db.query(sql, [productName, category, quantityInStock, unitPrice, supplierName, dateReceived, req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json({ message: 'Product profile adjusted clean.' });
    });
});

app.delete('/api/products/:id', isAuthenticated, (req, res) => {
    db.query('DELETE FROM Product WHERE productCode = ?', [req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json({ message: 'Product index dropped.' });
    });
});

// ==========================================
// --- 5. CRUD OPERATIONS: WAREHOUSE ---
// ==========================================

app.post('/api/warehouses', isAuthenticated, (req, res) => {
    const { warehouseCode, warehouseName, warehouseLocation } = req.body;
    const sql = 'INSERT INTO Warehouse (warehouseCode, warehouseName, warehouseLocation) VALUES (?, ?, ?)';
    
    db.query(sql, [warehouseCode, warehouseName, warehouseLocation], (err, result) => {
        if (err) {
            console.error("❌ WAREHOUSE REGISTRY FAULT:", err);
            return res.status(500).json({ error: err.message });
        }
        res.status(201).json({ message: 'Storage complex cataloged successfully.' });
    });
});

app.get('/api/warehouses', isAuthenticated, (req, res) => {
    db.query('SELECT * FROM Warehouse', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json(results);
    });
});

app.put('/api/warehouses/:id', isAuthenticated, (req, res) => {
    const { warehouseName, warehouseLocation } = req.body;
    const sql = 'UPDATE Warehouse SET warehouseName = ?, warehouseLocation = ? WHERE warehouseCode = ?';
    
    db.query(sql, [warehouseName, warehouseLocation, req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json({ message: 'Warehouse profile adjusted successfully.' });
    });
});

app.delete('/api/warehouses/:id', isAuthenticated, (req, res) => {
    db.query('DELETE FROM Warehouse WHERE warehouseCode = ?', [req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json({ message: 'Warehouse center decommissioned.' });
    });
});

// ==========================================
// --- 6. CRUD OPERATIONS: STOCK TRANSACTION ---
// ==========================================

app.post('/api/transactions', isAuthenticated, (req, res) => {
    const { transactionDate, quantityMoved, transactionType, productCode, warehouseCode } = req.body;
    const sql = 'INSERT INTO StockTransaction (transactionDate, quantityMoved, transactionType, productCode, warehouseCode) VALUES (?, ?, ?, ?, ?)';
    
    db.query(sql, [transactionDate, quantityMoved, transactionType, productCode, warehouseCode], (err, result) => {
        if (err) {
            console.error("❌ STOCK TRANSACTION WRITE FAULT:", err);
            return res.status(500).json({ error: err.message });
        }
        res.status(201).json({ message: 'Transaction tracking item committed.', transactionId: result.insertId });
    });
});

app.get('/api/transactions', isAuthenticated, (req, res) => {
    db.query('SELECT * FROM StockTransaction', (err, results) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json(results);
    });
});

app.put('/api/transactions/:id', isAuthenticated, (req, res) => {
    const { transactionDate, quantityMoved, transactionType, productCode, warehouseCode } = req.body;
    const sql = 'UPDATE StockTransaction SET transactionDate = ?, quantityMoved = ?, transactionType = ?, productCode = ?, warehouseCode = ? WHERE transactionID = ?';
    
    db.query(sql, [transactionDate, quantityMoved, transactionType, productCode, warehouseCode, req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json({ message: 'Transaction tracking file structural update finalized.' });
    });
});

app.delete('/api/transactions/:id', isAuthenticated, (req, res) => {
    db.query('DELETE FROM StockTransaction WHERE transactionID = ?', [req.params.id], (err, result) => {
        if (err) return res.status(500).json({ error: err.message });
        res.status(200).json({ message: 'Transaction reference deleted securely.' });
    });
});

app.listen(PORT, () => {
    console.log(`🚀 Administrative system engine online streaming on: http://localhost:${PORT}`);
});