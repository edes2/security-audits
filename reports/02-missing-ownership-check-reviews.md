# Missing Ownership Check in `/rest/products/reviews` (PUT)

**Target:** OWASP Juice Shop (training target)
**File:** [`routes/updateProductReviews.ts`](https://github.com/juice-shop/juice-shop/blob/master/routes/updateProductReviews.ts)
**Category:** OWASP Top 10 — A01:2021 Broken Access Control
**Method:** Static source review

## 1. Description

The route that edits a product review reads the authenticated user, but
never checks that the user owns the review being edited:

```ts
const user = security.authenticatedUsers.from(req)
db.reviewsCollection.update(
  { _id: req.body.id },
  { $set: { message: req.body.message } },
  { multi: true }
)
```

`user` is read only to decide which challenge to mark as solved — it is
never used in the MongoDB filter. The filter is `{ _id: req.body.id }`, a
review ID supplied by the client, with no `author` or `UserId` constraint.

## 2. Steps to reproduce (local instance only)

1. Log in as any user and find the `_id` of a review written by another
   user (returned by `GET /rest/products/:id/reviews`).
2. `PUT /rest/products/reviews` with body:
   ```json
   { "id": "<other user's review id>", "message": "edited by someone else" }
   ```
3. The update succeeds and the review's text changes, even though the
   authenticated user is not its author. This is Juice Shop's own
   `forgedReviewChallenge`.

A second issue is in the same filter: `{ _id: req.body.id }` is not
guaranteed to be a single document. If `req.body.id` matches more than one
review — the intended "trick" behind `noSqlReviewsChallenge` — the
`multi: true` option lets one request edit several reviews at once.

## 3. Root cause

- The endpoint authenticates the caller (`security.authenticatedUsers.from`)
  but does not authorize the specific action: it never confirms the caller
  is the review's author before allowing the write.
- The MongoDB filter trusts a client-supplied ID with no ownership
  predicate and permits bulk updates (`multi: true`) on a filter that was
  only ever meant to match one document.

## 4. Fix

Add the author to the filter and drop `multi: true`, since a review update
should only ever touch exactly one document:

```ts
const user = security.authenticatedUsers.from(req)
db.reviewsCollection.update(
  { _id: req.body.id, author: user?.data?.email },
  { $set: { message: req.body.message } }
)
```

If the caller does not own the review, the filter matches zero documents
and the update is a no-op; the route should then return `404` rather than a
success response.

## 5. Regression test

```ts
it('should not let a user edit another user\'s review', async () => {
  const otherUsersReviewId = await createReviewAs(userA)
  const res = await request(app)
    .put('/rest/products/reviews')
    .set('Authorization', `Bearer ${userBToken}`)
    .send({ id: otherUsersReviewId, message: 'hijacked' })

  expect(res.status).toBe(404)
  const review = await getReview(otherUsersReviewId)
  expect(review.message).not.toBe('hijacked')
})
```

This test fails against the vulnerable code (the edit succeeds) and passes
once the filter includes the author check.
