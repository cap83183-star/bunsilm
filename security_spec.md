# Security Specification: Lost & Found Firestore Rules

## 1. Data Invariants
1. Every document in `/lost_items/{itemId}` belongs strictly to the verified authenticated creator (`ownerId == request.auth.uid`, `email_verified == true`).
2. `itemId` and `ownerId` must match `^[a-zA-Z0-9_\-]+$` and be at most 128 characters.
3. All required fields (`itemName`, `category`, `foundLocation`, `status`, `ownerId`, `createdAt`, `updatedAt`) must be present with strict type and length limits (`itemName <= 100`, `category <= 50`, `foundLocation <= 120`).
4. On creation, `status` must start as `'보관중'`, `returnedAt` must not exist, and `createdAt == request.time && updatedAt == request.time`.
5. On update, only a transition from `'보관중'` to `'반환 완료'` is allowed (`affectedKeys().hasOnly(['status', 'updatedAt', 'returnedAt'])`), with `updatedAt == request.time` and `returnedAt == request.time`. Once `'반환 완료'`, the document is terminally locked.
6. Blanket reads (`allow list: if isSignedIn()`) are forbidden; `list` and `get` enforce `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated create (`request.auth == null`) -> `PERMISSION_DENIED`
2. Unverified email create (`email_verified == false`) -> `PERMISSION_DENIED`
3. Identity spoofing on create (`ownerId != request.auth.uid`) -> `PERMISSION_DENIED`
4. Shadow field injection on create (`extraField: true`) -> `PERMISSION_DENIED`
5. State shortcutting on create (`status: '반환 완료'`) -> `PERMISSION_DENIED`
6. Fake client timestamp on create (`createdAt != request.time`) -> `PERMISSION_DENIED`
7. Resource poisoning on ID (`itemId` > 128 chars or invalid chars) or `itemName` > 100 chars -> `PERMISSION_DENIED`
8. Cross-user read/list (`resource.data.ownerId != request.auth.uid`) -> `PERMISSION_DENIED`
9. Cross-user update (`existing().ownerId != request.auth.uid`) -> `PERMISSION_DENIED`
10. Terminal state bypass (updating a document whose `status == '반환 완료'`) -> `PERMISSION_DENIED`
11. Immutable field tampering on update (changing `itemName`, `category`, `foundLocation`, `ownerId`, or `createdAt`) -> `PERMISSION_DENIED`
12. Delete attempt by any user (`allow delete: if false`) -> `PERMISSION_DENIED`
