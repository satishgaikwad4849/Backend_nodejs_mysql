const express = require('express');
const mysql = require('mysql2/promise');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = 5000;
const JWT_SECRET = 'super_secure_vault_key_xyz_987'; 

app.use(cors());
app.use(express.json());

const pool = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: 'Password@1221',
  database: 'user_management', 
  waitForConnections: true,
  connectionLimit: 12,
  queueLimit: 0
});

// Middleware to authenticate JWT token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Safe split

  if (!token) return res.status(401).json({ error: 'Access denied.' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token.' });
    req.user = user;
    next();
  });
};

// [POST] Account Registration
app.post('/api/auth/register', async (req, res) => {
  const { firstName, lastName, email, password, phone } = req.body;
  if (!firstName || !lastName || !email || !password) {
    return res.status(400).json({ error: 'All core parameters must be supplied.' });
  }
  try {
    const saltRounds = 10;
    const encryptedPassword = await bcrypt.hash(password, saltRounds);
    const sqlInsert = 'INSERT INTO registered_users (first_name, last_name, email, password, phone_number) VALUES (?, ?, ?, ?, ?)';
    const [result] = await pool.execute(sqlInsert, [firstName, lastName, email.toLowerCase().trim(), encryptedPassword, phone || null]);
    return res.status(201).json({ success: true, message: 'User registered.', userId: result.insertId });
  } catch (error) {
    if (error.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'Email already bound to a profile.' });
    return res.status(500).json({ error: 'Internal system failure.' });
  }
});

// [POST] Account Login
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Credentials required.' });

  try {
    const [rows] = await pool.execute('SELECT * FROM registered_users WHERE email = ? LIMIT 1', [email.toLowerCase().trim()]);
    if (rows.length === 0) return res.status(401).json({ error: 'Invalid identification credentials.' });

    const matchedUser = rows[0];
    if (!matchedUser.is_active) return res.status(403).json({ error: 'Profile suspended.' });

    const valuesMatch = await bcrypt.compare(password, matchedUser.password);
    if (!valuesMatch) return res.status(401).json({ error: 'Invalid identification credentials.' });

    const token = jwt.sign({ id: matchedUser.id, email: matchedUser.email }, JWT_SECRET, { expiresIn: '2h' });

    return res.status(200).json({
      success: true,
      token,
      profile: {
        id: matchedUser.id,
        firstName: matchedUser.first_name,
        lastName: matchedUser.last_name,
        email: matchedUser.email,
        phone: matchedUser.phone_number
      }
    });
  } catch (error) {
    return res.status(500).json({ error: 'Processing failure.' });
  }
});

// [GET] Fetch Logged-In User Profile details dynamically via Token verification
app.get('/api/auth/me', authenticateToken, async (req, res) => {

  try {

    const [rows] = await pool.execute(
      `
      SELECT 
        id,
        first_name AS firstName,
        last_name AS lastName,
        email,
        phone_number AS phone,
        is_active

      FROM registered_users

      WHERE id = ?

      LIMIT 1
      `,
      [req.user.id]
    );


    if(rows.length === 0){

      return res.status(404).json({
        error:"User not found"
      });

    }


    if(rows[0].is_active === 0){

      return res.status(403).json({
        error:"Account inactive"
      });

    }


    delete rows[0].is_active;


    res.json({

      success:true,

      profile:rows[0]

    });


  } catch(error){

    console.error(error);

    res.status(500).json({

      error:"Failed to fetch profile"

    });

  }

});

// [PUT] Update Profile Information & Optional Password Change [PROTECTED]
app.put('/api/auth/update', authenticateToken, async (req, res) => {
  const { firstName, lastName, email, phone, currentPassword, newPassword } = req.body;
  const userId = req.user.id;

  if (!firstName || !lastName || !email) {
    return res.status(400).json({ error: 'First name, last name, and email fields are required.' });
  }

  try {
    // 1. Fetch current user data to verify password (if modifying sensitive settings or password)
    const [rows] = await pool.execute('SELECT * FROM registered_users WHERE id = ? LIMIT 1', [userId]);
    if (rows.length === 0) return res.status(404).json({ error: 'User workspace not found.' });
    const user = rows[0];

    // 2. Base SQL compilation
    let query = 'UPDATE registered_users SET first_name = ?, last_name = ?, email = ?, phone_number = ?';
    let queryParams = [firstName, lastName, email.toLowerCase().trim(), phone || null];

    // 3. Handle Password Mutation request safely
    if (newPassword) {
      if (!currentPassword) {
        return res.status(400).json({ error: 'You must provide your current password to authorize changes.' });
      }
      const isPasswordValid = await bcrypt.compare(currentPassword, user.password);
      if (!isPasswordValid) {
        return res.status(401).json({ error: 'The current password provided is incorrect.' });
      }
      
      const saltRounds = 10;
      const hashedNewPassword = await bcrypt.hash(newPassword, saltRounds);
      query += ', password = ?';
      queryParams.push(hashedNewPassword);
    }

    query += ' WHERE id = ?';
    queryParams.push(userId);

    await pool.execute(query, queryParams);

    return res.json({
      success: true,
      message: 'Your profile registry parameters have updated successfully.',
      profile: { id: userId, firstName, lastName, email, phone }
    });

  } catch (error) {
    console.error('Update database error:', error);
    if (error.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'This email address is already taken.' });
    return res.status(500).json({ error: 'Internal pipeline fault during update runtime.' });
  }
});


// [GET] Fetch Authenticated Private Notes [PROTECTED]
app.get('/api/profile/notes', authenticateToken, async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT notes FROM registered_users WHERE id = ? LIMIT 1', [req.user.id]);
    
    if (rows.length === 0) {
      return res.status(404).json({ error: 'User workspace not found.' });
    }

    return res.json({
      success: true,
      notes: rows[0].notes || '' // Correct positional notation pointer parsing
    });
  } catch (error) {
    console.error('Fetch notes error:', error);
    return res.status(500).json({ error: 'Internal pipeline fault during notes retrieval.' });
  }
});

// [PUT] Update / Save Authenticated Private Notes [PROTECTED]
app.put('/api/profile/notes', authenticateToken, async (req, res) => {
  const { notes } = req.body;
  try {
    const [result] = await pool.execute(
      'UPDATE registered_users SET notes = ? WHERE id = ?', 
      [notes || '', req.user.id]
    );

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'User workspace not found.' });
    }

    return res.json({
      success: true,
      message: 'Private notes saved securely.'
    });
  } catch (error) {
    console.error('Save notes error:', error);
    return res.status(500).json({ error: 'Internal pipeline fault during notes save process.' });
  }
});
// ==========================================
// PRODUCT LIST & CHECKMARK API ENDPOINTS [PROTECTED]
// ==========================================

// [GET] Fetch all master products along with the checked state for the logged-in user
app.get('/api/products', authenticateToken, async (req, res) => {
  const userId = req.user.id;
  try {
    // Left join checks if a record exists in user_products for this specific user
    const sqlQuery = `
      SELECT 
        p.id, 
        p.name, 
        p.category, 
        p.price,
        IF(up.user_id IS NULL, FALSE, TRUE) AS isChecked
      FROM products p
      LEFT JOIN user_products up ON p.id = up.product_id AND up.user_id = ?
      ORDER BY p.name ASC
    `;
    const [rows] = await pool.execute(sqlQuery, [userId]);
    
    // Explicitly convert numeric 0/1 booleans from MySQL into true JavaScript booleans
    const formattedProducts = rows.map(prod => ({
      ...prod,
      isChecked: !!prod.isChecked
    }));

    return res.json({ success: true, products: formattedProducts });
  } catch (error) {
    console.error('Fetch products error:', error);
    return res.status(500).json({ error: 'Failed to retrieve inventory items.' });
  }
});

// [POST] Toggle checkmark state (Add if checked, Delete if unchecked)
app.post('/api/products/toggle', authenticateToken, async (req, res) => {
  const userId = req.user.id;
  const { productId, isChecked } = req.body;

  if (!productId) {
    return res.status(400).json({ error: 'Product ID parameter is required.' });
  }

  try {
    if (isChecked) {
      // User checked the box -> Insert relation using IGNORE to gracefully handle duplicates
      await pool.execute(
        'INSERT IGNORE INTO user_products (user_id, product_id) VALUES (?, ?)',
        [userId, productId]
      );
    } else {
      // User unchecked the box -> Remove association row
      await pool.execute(
        'DELETE FROM user_products WHERE user_id = ? AND product_id = ?',
        [userId, productId]
      );
    }

    return res.json({ success: true, message: 'Selection state modified successfully.' });
  } catch (error) {
    console.error('Toggle selection error:', error);
    return res.status(500).json({ error: 'Failed to process selection state.' });
  }
});


app.listen(PORT, () => console.log(`🚀 Server up on port ${PORT}`));
