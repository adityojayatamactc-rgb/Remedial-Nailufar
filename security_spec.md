# Security Specification — Portal Remedial PKBM Nailufar

## 1. Data Invariants
1. **Identity Integrity**: Every `ExamAttempt` created by a student MUST carry `studentUid == request.auth.uid` and `request.auth.token.email_verified == true`. Students cannot forge attempts for another `studentUid`.
2. **Terminal Attempt Immutability**: Once an `ExamAttempt` is submitted (`create`), students cannot `update` or `delete` their score, answers, or `passed` status. Only `isAdmin()` can correct or delete attempts.
3. **Admin Privilege Isolation**: Only bootstrapped admin (`yati.wardono@gmail.com` with `email_verified == true`) or UIDs present in `/admins/{uid}` have admin access (`create`/`delete` students, `create`/`update`/`delete` `customQuestions`, full `list` on `attempts`).
4. **Student Roster Update Guard**: Verified students may only update `remedialScores`, `updatedByUid`, and `updatedAt` on `/students/{studentId}` when completing a remedial exam; `id`, `name`, `grade`, `asasScores`, and `createdAt` remain immutable to non-admins.
5. **No Blanket List Queries**: Every `allow list` rule evaluates `resource.data` (`resource.data.studentUid == request.auth.uid`, `resource.data.program == 'Paket C Setara SMA'`, or `resource.data.grade in [10, 11, 12]`) or `isAdmin()`.
6. **Temporal Integrity & Path Hardening**: All document IDs are validated with `isValidId()` (`^[a-zA-Z0-9_\\-]+$`, max 128 chars), and `createdAt`/`updatedAt`/`submittedAt` must equal `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Attempt Create**: Anonymous/null `request.auth` attempts to create `/attempts/att1`.
2. **Unverified Email Admin Spoof**: Token with `email: 'yati.wardono@gmail.com'` and `email_verified: false` attempts to create `/customQuestions/q1`.
3. **Identity Spoofing on Attempt**: Verified student (`uid: s1`) creates `/attempts/att2` with `studentUid: 's2'`.
4. **Score Tampering on Attempt Update**: Verified student (`uid: s1`) updates `/attempts/att1` changing `score` from `50` to `95` and `passed` to `true`.
5. **Shadow Ghost Field Injection**: Admin or student includes `"isSuperAdmin": true` in `/students/stu_1` or `/attempts/att1`.
6. **Student Modifying Own ASAS Initial Score**: Non-admin verified user updates `asasScores` in `/students/stu_1`.
7. **Non-Admin Creating Question Bank**: Non-admin student tries to create `/customQuestions/q_hack`.
8. **Path Poisoning (Oversized ID)**: User attempts to create `/attempts/${'a'.repeat(300)}` or `/attempts/bad$id`.
9. **Client Timestamp Forgery**: Student creates `/attempts/att3` with `submittedAt` set to a past client timestamp instead of `serverTimestamp()`.
10. **Cross-Student Attempt Read**: Verified student `uid: s1` attempts `get` on `/attempts/att_of_s2` where `studentUid == 's2'`.
11. **Self-Assigned Admin Escalation**: Non-admin user tries to write `/admins/${request.auth.uid}` with `{ role: 'admin' }`.
12. **Oversized Stimulus Injection (Denial of Wallet)**: Request sends a `50000`-char string in `question` or `stimulus` field.
