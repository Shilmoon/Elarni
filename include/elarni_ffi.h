#ifndef ELARNI_FFI_H
#define ELARNI_FFI_H

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/**
 * A stored REALITY shortId or serverName outlives a fetch that rotates it only this long after
 * the node's last good connect: a value the panel retired then fails every connect, and the
 * first refresh past the window takes the fetched one.
 */
#define KEEP_ROTATED_SECONDS 86400.0

#define ELARNI_ABI_VERSION 1

#define ELARNI_SCHEMA_MIN 1

#define ELARNI_SCHEMA_MAX 1

#define ROUTE_MODEL_V2_VERSION 2

#define POLICY_CATALOG_VERSION 2

#define ROUTING_POLICY_VERSION 1

#define MAX_POLICY_GROUPS 128

#define MAX_POLICY_GROUP_MEMBERS 64

#define MAX_POLICY_TOTAL_MEMBERSHIPS 1024

#define MAX_POLICY_GROUP_NAME_BYTES 128

#define MAX_POLICY_RULES 128

#define MAX_POLICY_ID_BYTES 128

#define MAX_POLICY_MATCHER_BYTES 512

#define MAX_ROUTING_INPUT_BYTES ((4 * 1024) * 1024)

#define MAX_ROUTING_TARGETS 100000

#define MAX_DNS_HOSTS 4096

/**
 * The version of `DnsLookups` this reader understands; another is refused, not guessed at.
 */
#define DNS_LOOKUPS_VERSION 1

/**
 * The most resolvers a profile lists, as the compiler takes them.
 */
#define MAX_DNS_LOOKUPS 4

/**
 * The most names the network's resolver is asked for first.
 */
#define MAX_SYSTEM_DNS_NAMES 1024

/**
 * Owns nothing yet: every request is independent.
 */
typedef struct ElarniHandle ElarniHandle;

typedef struct ElarniBuffer {
  uint8_t *data;
  size_t len;
  size_t capacity;
} ElarniBuffer;

typedef uint32_t ElarniStatus;

#define ELARNI_STATUS_OK 0

#define ELARNI_STATUS_INVALID_ARGUMENT 1

#define ELARNI_STATUS_UNSUPPORTED_VERSION 2

#define ELARNI_STATUS_REQUEST_TOO_LARGE 3

#define ELARNI_STATUS_RESPONSE_TOO_LARGE 4

#define ELARNI_STATUS_PARSE_ERROR 6

#define ELARNI_STATUS_COMPILE_ERROR 7

#define ELARNI_STATUS_PER_APP_TARGET_CHAINED 8

#define ELARNI_STATUS_PANIC 255

uint32_t elarni_abi_version(void);

uint32_t elarni_schema_min(void);

uint32_t elarni_schema_max(void);

struct ElarniHandle *elarni_handle_new(void);

/**
 * # Safety
 * `handle` must be null or a pointer returned by `elarni_handle_new` that has not been freed.
 */
void elarni_handle_free(struct ElarniHandle *handle);

/**
 * # Safety
 * `buffer` must be null or point to a buffer returned by this library and not yet freed.
 */
void elarni_buffer_free(struct ElarniBuffer buffer);

/**
 * # Safety
 * `handle` and `output` must be live writable pointers. `request` must point to `request_len`
 * readable bytes for this call. Input and output memory must not overlap.
 */
ElarniStatus elarni_request(struct ElarniHandle *handle,
                            const uint8_t *request,
                            size_t request_len,
                            struct ElarniBuffer *output);

#endif  /* ELARNI_FFI_H */
