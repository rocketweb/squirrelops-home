# SquirrelOps notification wire v1

Run `bash wire/jvm/check.sh` from the repository root with JDK 21 to check
the shared fixture independently. The script downloads two checksum-pinned
test libraries to a temporary directory. The consumer validates the signed
enrollment request, invitation, encrypted claim, comparison code and sealed
alert, then rejects modified, truncated and expired frames. It uses synthetic
data and does not contact a notification provider.

All integers are unsigned, big endian. Use canonical lowercase hex in HTTPS payloads for identifiers, keys, nonces, sealed blobs and signatures. QR payloads use unpadded base64url. APNs and FCM payloads use standard base64. Do not sign reserialized JSON. Sign the exact UTF-8 request bytes.

## Sealed alerts

Encode the ordered JSON keys `v,msg_id,alert_id,event,severity,alert_type,title,body,created_at,sent_at,sensor,delayed_seconds,kind` and optional `valid_until` compactly in UTF-8. A logical message ID is 16 opaque bytes retained across retries. The Linux sender uses the first 16 bytes of HMAC-SHA256 over the message kind and ordered delivery revisions with a random per-recipient key. Tests and check-in notices use fresh random IDs. Prefix the JSON length in two bytes, pad with zeros to 1,024 bytes and truncate only the body at a character boundary with a final ellipsis when needed.

Use RFC 9180 HPKE base mode with X25519 / HKDF-SHA256 / ChaCha20-Poly1305 and info ASCII `squirrelops-push/1` followed by the 16-byte route. The result is a 32-byte encapsulated key followed by 1,040 bytes of authenticated ciphertext. Sign ASCII `squirrelops-push-msg/1` followed by route and result with ECDSA P-256 SHA-256, raw r || s (64 bytes). Check the signature before opening. A delivery payload's `so` object contains v = 1, r = route, c = result, s = signature. Keep all descriptions in the encrypted object.

## Enrollment and renewal

The QR contains 01, a 16-byte enrollment ID, a 32-byte secret and a 33-byte compressed sender public key. The sender opens a signed enrollment using id, v, platform and transport. The phone's claim has the shape in registration.schema.json. Use only ios / apns_relay or android / fcm_relay, with one isolated provider environment per deployment. The relay sends a challenge containing the enrollment ID, matching platform and transport, and 32 random bytes as a nonce. Complete with nonce and blob. No provider registration is sent to the sensor.

The blob contains v, platform, transport, device_key (32-byte X25519 public key), name and model. Derive 32 bytes with HKDF-SHA256 from the secret, salt enrollment ID, info `squirrelops-enroll-blob/1`. Prefix a fresh 12-byte nonce to ChaCha20-Poly1305 output with AAD enrollment ID || sender. Compare decrypted scope with signed scope. Compare six digits computed from the first four bytes of HKDF with the same salt and secret and info `squirrelops-enroll-sas/1` || SHA256(blob) || route, modulo 1000000. Finish binds route_id and blob_sha256 to the approved claim. Expire invitations after 600 seconds.

Return independent 32-byte deletion and renewal credentials once. Use the appropriate Bearer credential for deletion or registration replacement. For renewal POST the registration and generation to /v1/routes/{id}/registrations, then nonce and generation to /v1/routes/{id}/registrations/{attempt}/complete. Only a successful challenge advances generation. Never put a provider token or a Bearer credential into a URL.

Signed requests carry X-SO-Key, X-SO-Time (decimal Unix seconds), X-SO-Nonce (16 random bytes), X-SO-Signature. Join `squirrelops-relay-req/1`, configured lowercase host, uppercase method, exact path, timestamp, nonce and lowercase hex SHA-256 of body with LF and no trailing newline.

A sensor can sign an empty-body GET or DELETE to `/v1/sender/routes/{id}`. GET reports only whether the route is active for that sender. DELETE removes only that sender’s matching route and succeeds idempotently. Disabling a phone cancels local work first. Retain unfinished cleanup across restarts. HTTPS never carries alert frames.

## Beat

After a 64-byte challenge with 32 random leading bytes, send 1,280-byte binary messages every 10 seconds without compression or pings. Each has a type byte, an incrementing 8-byte number starting at 1, body and random padding. Hello (16) signs `squirrelops-beat/1` || challenge prefix and carries sender then signature. Padding (0) has no body. Check (3) and delete (4) carry route. Push (1) carries route, urgency byte (0 or 1), 16-byte opaque collapse ID, 4-byte expiry seconds, sealed alert and signature. Silence (2) appends a 4-byte threshold, 0 to clear.

Each 64-byte acknowledgment has flags (bit 0 for a prior silence notification), frame number, prior result frame number or zero, result byte (0 none, 1 accepted, 2 gone, 3 slow down, 4 refused), 4-byte retry seconds, 4-byte silence duration and 38 random bytes. Acknowledge before dispatch. Retry an unresolved push after three slots. Provider acceptance never proves presentation.
