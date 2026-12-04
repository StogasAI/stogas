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
    "\"public_key\":\""
    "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"
    "f5vc8g=="
    "\","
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
