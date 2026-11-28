# SQL Injection in `/rest/user/login`

**Target:** OWASP Juice Shop (training target)
**File:** [`routes/login.ts`](https://github.com/juice-shop/juice-shop/blob/master/routes/login.ts), line 36
**Category:** OWASP Top 10 — A03:2021 Injection
**Method:** Static source review

## 1. Description

The login route builds a SQL query by concatenating the request body
directly into the string, instead of using a parameterized query:

```ts
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}'
   AND password = '${security.hash(req.body.password || '')}'
   AND deletedAt IS NULL`,
  { model: UserModel, plain: true }
)
```

`req.body.email` is inserted between single quotes with no escaping or
parameter binding. Any value that closes the quote and adds SQL is
executed as part of the query.

## 2. Steps to reproduce (local instance only)

1. Run the app locally: `docker run --rm -p 3000:3000 bkimminich/juice-shop`.
2. `POST http://localhost:3000/rest/user/login` with body:
   ```json
   { "email": "' OR 1=1--", "password": "x" }
   ```
3. The crafted `email` closes the string literal, and `OR 1=1--` makes the
   `WHERE` clause always true, comments out the password check, and returns
   the first row in the `Users` table — the administrator account — without
   knowing any password.

This is Juice Shop's own `loginAdminChallenge`; the application is designed
to be broken this way for training.

## 3. Root cause

- User input reaches a query string via template-literal concatenation.
- `password` is hashed before concatenation, which stops password-based
  injection but not email-based injection, because the email branch is
  unhashed string concatenation.
- The query uses `sequelize.query` (raw SQL) instead of the model's query
  builder (`UserModel.findOne({ where: { email, password } })`), which would
  bind parameters automatically.

## 4. Fix

Replace the raw query with Sequelize's parameterized query builder, or pass
bind parameters explicitly:

```ts
UserModel.findOne({
  where: {
    email: req.body.email || '',
    password: security.hash(req.body.password || ''),
    deletedAt: null
  }
})
```

Both approaches send the values as bound parameters, so the database driver
never interprets them as SQL syntax.

## 5. Regression test

```ts
it('should not authenticate with a SQL injection payload in email', async () => {
  const res = await request(app).post('/rest/user/login').send({
    email: "' OR 1=1--",
    password: 'anything'
  })
  expect(res.status).toBe(401)
})
```

This test fails against the vulnerable code (it returns 200 with the admin
token) and passes once the query is parameterized.
