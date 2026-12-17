# SafeRoute X Security Specification (Payload-First Threat Model)

## Data Invariants
1. **Least-Privilege Profile & Role Isolation**: Users can only read/write their own `/profiles/{uid}` document and cannot self-assign `role: "moderator"` or `role: "admin"` on create or update.
2. **PII Containment**: `profiles` and `trusted_contacts` (containing emails/phone numbers) are strictly readable only by the owning UID or verified administrator. `incidents` contains zero user PII.
3. **Immutable Ownership & Temporal Integrity**: `userId` / `reporterUid` and `createdAt` (`request.time`) cannot be forged on creation or altered on update.
4. **Incident Moderation Boundary**: Regular users can create `incidents` only in `verificationStatus: "pending"` (or `flagged_duplicate` from duplicate detector) with `reportSource: "community"`. Only verified moderators or admins can set `verificationStatus: "verified"` or `"rejected"`.
5. **Terminal State Locking**: Once an `emergency_alerts` document reaches `deliveryStatus: "acknowledged"`, or a `journeys` document reaches `status: "completed"` or `"cancelled"`, non-admin updates are blocked.
6. **Append-Only Audit Logs**: `/audit_logs/{logId}` cannot be updated or deleted by regular users.

## Dirty Dozen Adversarial Payloads
1. **Role Self-Escalation**: Creating `/profiles/{uid}` with `role: "admin"`.
2. **Shadow Field Injection**: Creating `/incidents/{id}` with an unallowed extra field `adminOverride: true`.
3. **ID Poisoning**: Writing to `/trusted_contacts/invalid$id*with!chars` or >128 char ID.
4. **Owner Spoofing**: Creating `/trusted_contacts/{id}` with `userId` != `request.auth.uid`.
5. **PII Scraping**: Listing `/trusted_contacts` or `/profiles` without `userId == request.auth.uid`.
6. **Unverified Email Bypass**: Attempting writes without `request.auth.token.email_verified == true`.
7. **Timestamp Forgery**: Creating `/incidents/{id}` with backdated `createdAt` != `request.time`.
8. **Self-Verification**: Creating `/incidents/{id}` with `verificationStatus: "verified"` as a standard user.
9. **Moderator Impersonation**: Creating `/incident_verifications/{id}` as a standard user.
10. **Terminal SOS Tampering**: Updating `/emergency_alerts/{id}` after `deliveryStatus == "acknowledged"`.
11. **Audit Log Erasure**: Deleting or updating `/audit_logs/{id}` to hide tampering.
12. **Resource Exhaustion**: Submitting a 50KB description string into `/incidents/{id}` exceeding `maxLength: 1500`.
