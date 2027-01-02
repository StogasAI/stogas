#ifndef STOGAS_H
#define STOGAS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct StogasTransport StogasTransport;
typedef struct StogasEvidence StogasEvidence;
typedef struct StogasEvidenceSnapshot StogasEvidenceSnapshot;

/* Offline evidence. Configuration: {"environment":"staging"|"prod", "root"?: {...},
 * "requirements"?: {...}}, where root is a root document as an environment's root file gives
 * it: key_id, public_key, rekor_public_key and rekor_v2. Omit root for the compiled Stogas
 * authority. Optional requirements is an object of requirements of your own that every
 * gateway's hardware report must meet, on top of what signed evidence requires.
 * An explicit root is local caller configuration, never downloaded evidence input.
 * Calls return the same owned JSON envelope, with a fixed `code` on errors.
 * Snapshots own their verified state and may outlive refresh or the verifier.
 * Free handles exactly once, after their concurrent operations finish.
 */
char *stogas_evidence_new(const uint8_t *configuration, size_t configuration_len, StogasEvidence **output);
void stogas_evidence_free(StogasEvidence *handle);
char *stogas_evidence_refresh(const StogasEvidence *handle, const uint8_t *evidence, size_t evidence_len, int64_t now_unix_ms, StogasEvidenceSnapshot **output);
void stogas_evidence_snapshot_free(StogasEvidenceSnapshot *handle);
/* A boot archive is the public file about a gateway's start, which the evidence hosts serve as
 * /ledger/boots/<boot_sha512>.json. */
char *stogas_evidence_verify_logged_boot(const StogasEvidenceSnapshot *handle, const uint8_t *archive, size_t archive_len, int64_t now_unix_ms);
/* Each content digest comes from the receipt content functions below, or is empty (length 0) to
 * leave that side unchecked: a receipt then proves only the rest.
 * This appraises the logged boot at now_unix_ms; it does not establish inference time.
 * The receipt input is the complete final stogas metadata JSON, including its receipt and the
 * salt of each side checked. */
char *stogas_evidence_verify_receipt(const StogasEvidenceSnapshot *handle, const uint8_t *archive, size_t archive_len, const uint8_t *receipt, size_t receipt_len, const uint8_t *request_digest, size_t request_digest_len, const uint8_t *response_digest, size_t response_digest_len, int64_t now_unix_ms);

/* Historical appraisal authenticates the archive at its log-inclusion time.
 * These operations never install current permission or alter learned revocations. */
char *stogas_evidence_verify_archive(const StogasEvidence *handle, const uint8_t *evidence, size_t evidence_len, int64_t now_unix_ms);
char *stogas_evidence_verify_boot_archive(const StogasEvidence *handle, const uint8_t *archive, size_t archive_len, const uint8_t *evidence, size_t evidence_len, int64_t now_unix_ms);
char *stogas_evidence_verify_receipt_archive(const StogasEvidence *handle, const uint8_t *archive, size_t archive_len, const uint8_t *evidence, size_t evidence_len, const uint8_t *receipt, size_t receipt_len, const uint8_t *request_digest, size_t request_digest_len, const uint8_t *response_digest, size_t response_digest_len, int64_t now_unix_ms);

/* Receipt content: the 64-byte SHA-512 of each side's RFC 8785 form, which a receipt commits
 * to. A request leaves out its top-level encryption_keys; a buffered response leaves out its
 * top-level stogas object. A stream reader takes each complete event as sent, and digests the
 * response the stream carries without the stogas object of its last events; a block of
 * comments, such as a keepalive, changes nothing. The digest of a Responses stream has 128 bytes:
 * the response's and then that of the list of the stream's events, because its last event alone
 * holds the response. The reader writes the length to digest_len. Status: 0 success, 1 not one
 * JSON object or event that a receipt can commit to, 3 an integer beyond -9007199254740991 to
 * 9007199254740991, 255 panic (discard the reader). A reader rejects every call after a
 * failure or its digest; free it exactly once.
 *
 * A proof key, as Stogas-Proof-Key sends it (32 bytes in unpadded base64url), gives each request
 * two salts, request first, for a request ID in the gateway's form of 36 lowercase characters.
 * Status 1 reports a key in any other form, and 2 an ID in any other form. Commitments, 64 bytes
 * each, commit content under these salts, as a receipt signs them and a request record holds
 * them: the request, the response and, for a response digest of 128 bytes, its stream's events. */
typedef struct StogasStreamContent StogasStreamContent;
uint32_t stogas_receipt_request_digest(const uint8_t *body, size_t body_len, uint8_t digest[64]);
uint32_t stogas_receipt_response_digest(const uint8_t *body, size_t body_len, uint8_t digest[64]);
uint32_t stogas_receipt_proof_salts(const uint8_t *key, size_t key_len, const uint8_t *request_id, size_t request_id_len, uint8_t salts[64]);
uint32_t stogas_receipt_commitments(const uint8_t salts[64], const uint8_t request_digest[64], const uint8_t *response_digest, size_t response_digest_len, uint8_t commitments[192]);
StogasStreamContent *stogas_stream_content_new(void);
uint32_t stogas_stream_content_push(StogasStreamContent *content, const uint8_t *event, size_t event_len);
uint32_t stogas_stream_content_digest(StogasStreamContent *content, uint8_t digest[128], size_t *digest_len);
void stogas_stream_content_free(StogasStreamContent *content);

#define STOGAS_ABI_VERSION 1
uint32_t stogas_abi_version(void);

/*
 * Start one managed SDK transport. Configuration is UTF-8 JSON:
 * {
 *   "environment": "prod",
 *   "security": "tls",
 *   "connections": 1
 * }
 *
 * These are the defaults. security accepts tls or e2ee; staging requires a staging build.
 * connections is how many connections, or sessions with e2ee, share the requests. Each stays on the
 * gateway that it reached, so more of them spread a heavy load over more gateways. It is no limit:
 * the transport opens further connections by itself when requests need them.
 * Optional key_exchange names a key exchange of the security mode, when not its default. tls has
 * secp384r1mlkem1024, the default, and mlkem1024. e2ee has mlkem1024, mlkem1024-p384 and
 * mlkem1024-x448-sntrup1277, the default.
 * Optional base_url overrides the HTTPS origin, never the compiled evidence authorities.
 * Optional proxy is a "socks5h://host:port" proxy, such as Tor's, for every connection.
 * Optional onion, true or false, reaches the environment at its onion address through proxy.
 * Optional encryption_keys is an object of organization keys by registered label, which go as
 * encryption_keys with each request that sends none.
 * Optional requirements is an object of requirements of your own that every gateway's hardware
 * report must meet, on top of what signed evidence requires.
 * Optional workload_identity signs the transport in as a workload: an object with api_key_id,
 * the ID of the API key that trusts it, and optionally identity_token_file, a file with the
 * platform's token, and audience. Without a file, the token comes from the variable
 * STOGAS_IDENTITY_TOKEN, or from GitHub Actions for audience. The transport then sends the
 * workload's access token with every request, in place of the API key that the client sends, and
 * renews it.
 * The first connection or session opens at once, and others when requests need them. There is no
 * evidence polling or inference replay.
 * On success, *transport_out owns a live
 * handle and the returned envelope contains {"base_url":"http://127.0.0.1:<port>/<capability>/v1",
 * "anthropic_base_url":"http://127.0.0.1:<port>/<capability>"}, the URLs for OpenAI's clients and
 * for Anthropic's, which add /v1 themselves.
 */
char *stogas_transport_start(
    const uint8_t *configuration,
    size_t configuration_len,
    StogasTransport **transport_out
);
/* Manual refresh returns whether the verified evidence changed. */
char *stogas_transport_refresh(const StogasTransport *transport);
/* Explicit graceful close waits up to five seconds for active work; it retains the handle. */
void stogas_transport_close(const StogasTransport *transport);
/* Release exactly once after concurrent calls finish. Finalizers may use this without waiting.
 * Explicit disposal should call close first, then free. */
void stogas_transport_free(StogasTransport *transport);

/*
 * Each operation returns an owned, NUL-terminated JSON envelope:
 *   {"ok":true,"value":...}
 *   {"ok":false,"error":"..."}
 * Release every non-NULL result with stogas_string_free.
 */
void stogas_string_free(char *value);

#ifdef __cplusplus
}
#endif

#endif
