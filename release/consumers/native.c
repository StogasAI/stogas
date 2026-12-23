#include "stogas.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET Socket;
#define close_socket closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int Socket;
#define INVALID_SOCKET (-1)
#define close_socket close
#endif

// A caller-owned offline root, the hardware session fixture's, which the managed transport
// never accepts. release/test_consumers.py keeps it equal to the fixture's.
static const char OFFLINE_ROOT[] =
    "{\"environment\":\"prod\",\"root\":{"
    "\"key_id\":\"stogas-fixture-root-20260920\","
    "\"rekor_public_key\":\"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVFAmxieXVVyYCcFGW4PHuM/twrzg6gN6TYfzKyL8tzZr4uq2LsR5SEM5kDMTMY+iM/0N8CZU1IUYOQ65qI7kSg==\","
    "\"public_key\":{"
    "\"mldsa87\":\""
    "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"
    "\","
    "\"ecdsa_p384\":\"MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE0hAYqkkzG4LkQ+qk6wD15g3Fl7dPC9wIqbJ1unR+cVssNzuoWW4C2fdlC/y/rbUEUa1Za+3fCZAE2TFxHOLPdrPZacpYFFBgzGUM764Qq446NBs7S7MSOKmnBdF/m9zy\","
    "\"ed448\":\"MEMwBQYDK2VxAzoAwmp2oZ+zT1NBjbfm26vbHk5MTHA/74zZ08nHL+ZE+qj/CpFV0Gl5AttmeXLUn1x9UfVSYmT9mNQA\","
    "\"slhdsa_sha2_256s\":\"MFAwCwYJYIZIAWUDBAMYA0EA8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fGCRejR825Qz+eajVSxIa3vaYRhkteVfsUuO654iAT/eg==\"},"
    "\"rekor_v2\":{\"first_indexes\":{\"log2025-1.rekor.sigstore.dev\":214868990},"
    "\"opened_from\":\"2026-11-24T22:51:00Z\"}}}";

static void require(int passed, const char *message) {
    if (!passed) { fprintf(stderr, "%s\n", message); exit(1); }
}

static void rejected(char *result, const char *code, const char *message) {
    if (!result || !strstr(result, "\"ok\":false") || !strstr(result, code)) {
        fprintf(stderr, "%s: %s\n", message, result ? result : "no result");
        exit(1);
    }
    stogas_string_free(result);
}

static char *configure(const char *configuration, StogasEvidence **evidence) {
    return stogas_evidence_new((const uint8_t *)configuration, strlen(configuration), evidence);
}

static void offline(void) {
    // A production package never starts staging transport or trusts the staging authority.
    StogasTransport *transport = NULL;
    const char *staging = "{\"environment\":\"staging\"}";
    char *result = stogas_transport_start((const uint8_t *)staging, strlen(staging), &transport);
    require(result && strstr(result, "\"ok\":false") && !transport, "Production package accepted staging transport");
    stogas_string_free(result);
    StogasEvidence *evidence = NULL;
    result = configure(staging, &evidence);
    require(result && strstr(result, "\"ok\":false") && !evidence, "Production package accepted staging evidence");
    stogas_string_free(result);

    // The compiled production authority loads only when its root names a Rekor key; without
    // one it fails closed for that reason alone and creates no owner. The live case, which
    // every full release passes, needs it to load.
    result = configure("{\"environment\":\"prod\"}", &evidence);
    require(result && (strstr(result, "\"ok\":true") ? evidence != NULL
        : evidence == NULL && strstr(result, "rekor_public_key") != NULL),
        "Production evidence authority failed for another reason");
    stogas_string_free(result);
    stogas_evidence_free(evidence);

    // Rejected evidence creates no owner.
    result = configure(OFFLINE_ROOT, &evidence);
    require(result && strstr(result, "\"ok\":true") && evidence, "The offline root was refused");
    stogas_string_free(result);
    StogasEvidenceSnapshot *snapshot = NULL;
    static const uint8_t malformed[] = "{\"body\":";
    rejected(stogas_evidence_refresh(evidence, malformed, sizeof(malformed) - 1, 1, &snapshot),
        "\"code\":\"invalid_evidence\"", "Malformed evidence was not rejected");
    require(!snapshot, "Rejected evidence returned a snapshot");
    rejected(stogas_evidence_verify_archive(evidence, malformed, sizeof(malformed) - 1, 1),
        "\"code\":\"invalid_evidence\"", "Malformed archive was not rejected");
    rejected(stogas_evidence_verify_logged_boot(NULL, NULL, 0, NULL, 0, 1),
        "\"code\":\"invalid_operation\"", "Missing snapshot was not rejected");
    stogas_evidence_free(evidence);
}

// Send a chat completion with an invalid API key through the loopback endpoint.
static void post_invalid_key(const char *started, char *response, size_t capacity) {
    const char *field = strstr(started, "\"base_url\":\"");
    unsigned port = 0;
    char path[256];
    require(field && sscanf(field + strlen("\"base_url\":\""), "http://127.0.0.1:%u%255[^\"]", &port, path) == 2
        && port > 0 && port < 65536, "Transport returned an unexpected base URL");
    static const char body[] = "{\"model\":\"stogas-status-monitor\",\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}]}";
    char request[1024];
    int length = snprintf(request, sizeof(request),
        "POST %s/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
        "Authorization: Bearer stogas-status-monitor-uncredentialed\r\nContent-Type: application/json\r\n"
        "Content-Length: %u\r\nConnection: close\r\n\r\n%s", path, port, (unsigned)(sizeof(body) - 1), body);
    require(length > 0 && (size_t)length < sizeof(request), "Request does not fit");
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Socket connection = socket(AF_INET, SOCK_STREAM, 0);
    require(connection != INVALID_SOCKET && connect(connection, (struct sockaddr *)&address, sizeof(address)) == 0,
        "Could not connect to the loopback endpoint");
    require(send(connection, request, length, 0) == length, "Could not send the request");
    size_t used = 0;
    int received;
    while (used + 1 < capacity && (received = (int)recv(connection, response + used, (int)(capacity - 1 - used), 0)) > 0)
        used += (size_t)received;
    response[used] = '\0';
    close_socket(connection);
}

static void live(const char *environment) {
#ifdef _WIN32
    WSADATA winsock;
    require(WSAStartup(MAKEWORD(2, 2), &winsock) == 0, "Winsock is unavailable");
#endif
    static const char *const modes[] = {"tls", "e2ee"};
    for (size_t index = 0; index < 2; index++) {
        char configuration[128];
        snprintf(configuration, sizeof(configuration), "{\"environment\":\"%s\",\"security\":\"%s\"}", environment, modes[index]);
        StogasTransport *transport = NULL;
        char *result = stogas_transport_start((const uint8_t *)configuration, strlen(configuration), &transport);
        if (!result || !strstr(result, "\"ok\":true") || !transport) {
            fprintf(stderr, "Live %s transport did not start: %s\n", modes[index], result ? result : "no result");
            exit(1);
        }
        char response[8192];
        post_invalid_key(result, response, sizeof(response));
        stogas_string_free(result);
        require(strncmp(response, "HTTP/1.1 401 ", 13) == 0 && strstr(response, "\"authentication_error\""),
            "The gateway did not reject the invalid key through the verified connection");
        result = stogas_transport_refresh(transport);
        require(result && strstr(result, "\"ok\":true"), "Live evidence refresh failed");
        stogas_string_free(result);
        stogas_transport_close(transport);
        stogas_transport_close(transport);
        rejected(stogas_transport_refresh(transport), "\"code\":\"invalid_operation\"", "A closed transport accepted a refresh");
        stogas_transport_free(transport);
    }
#ifdef _WIN32
    WSACleanup();
#endif
}

// Without STOGAS_LIVE, test the installed production package offline. With
// STOGAS_LIVE=staging|prod, send requests through that environment's gateways.
int main(void) {
    require(stogas_abi_version() == STOGAS_ABI_VERSION, "Native ABI mismatch");
    const char *environment = getenv("STOGAS_LIVE");
    if (environment) {
        require(strcmp(environment, "staging") == 0 || strcmp(environment, "prod") == 0, "STOGAS_LIVE must be staging or prod");
        live(environment);
        puts("Packaged native transport reached the gateway through attested TLS and E2EE");
    } else {
        offline();
        puts("Packaged native ABI, trust boundary and owner lifetime passed");
    }
    return 0;
}
