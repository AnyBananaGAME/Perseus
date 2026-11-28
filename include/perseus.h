#ifndef PERSEUS_H
#define PERSEUS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct PerseusNetherNet PerseusNetherNet;

typedef enum PerseusStatus {
    PERSEUS_OK = 0,
    PERSEUS_ERR_INVALID_ARGUMENT = -1,
    PERSEUS_ERR_OUT_OF_MEMORY = -2,
    PERSEUS_ERR_PEER_NOT_FOUND = -3,
    PERSEUS_ERR_CHANNEL_NOT_OPEN = -4,
    PERSEUS_ERR_BUFFER_TOO_SMALL = -5,
    PERSEUS_ERR_INVALID_OFFER = -6,
    PERSEUS_ERR_FAILED = -7,
    PERSEUS_ERR_SEND_QUEUE_FULL = -8
} PerseusStatus;

typedef enum PerseusChannel {
    PERSEUS_CHANNEL_RELIABLE = 0,
    PERSEUS_CHANNEL_UNRELIABLE = 1
} PerseusChannel;

typedef enum PerseusPeerEvent {
    PERSEUS_PEER_CONNECTED = 0,
    PERSEUS_PEER_DISCONNECTED = 1
} PerseusPeerEvent;

typedef struct PerseusAdvertisement {
    const char *name;
    int32_t protocol;
    const char *version;
    const char *level;
    int32_t players;
    int32_t max_players;
    int32_t game_type;
    uint8_t editor_world;
    uint8_t hardcore;
    uint8_t accepts_online_auth;
    uint8_t accepts_self_signed_auth;
    const char *nonce;
    int32_t connection_type;
} PerseusAdvertisement;

typedef struct PerseusOptions {
    uint8_t tls;
    uint8_t ephemeral_identity;
    const char *tls_certificate_path;
    const char *tls_private_key_path;
    const char *lan_address;
    const char *http_address;
    const char *rtc_address;
    const char *advertised_address;
    uint32_t max_peers;
} PerseusOptions;

typedef struct PerseusPorts {
    uint16_t lan_port;
    uint16_t http_port;
    uint16_t rtc_port;
} PerseusPorts;

typedef struct PerseusSlice {
    const uint8_t *ptr;
    size_t len;
} PerseusSlice;

typedef void (*PerseusDataCallback)(
    uint64_t remote_id,
    uint64_t connection_id,
    uint8_t channel,
    const uint8_t *data,
    size_t len,
    void *user_data
);

typedef void (*PerseusStateCallback)(
    uint64_t remote_id,
    uint64_t connection_id,
    uint8_t event,
    void *user_data
);

int32_t perseus_nethernet_create(
    uint64_t network_id,
    const PerseusAdvertisement *advertisement,
    const PerseusOptions *options,
    PerseusNetherNet **out_handle
);

int32_t perseus_nethernet_create_with_identity(
    uint64_t network_id,
    const PerseusAdvertisement *advertisement,
    const PerseusOptions *options,
    const char *identity_key_path,
    PerseusNetherNet **out_handle
);

void perseus_nethernet_destroy(PerseusNetherNet *handle);

int32_t perseus_nethernet_set_data_callback(
    PerseusNetherNet *handle,
    PerseusDataCallback callback,
    void *user_data
);

int32_t perseus_nethernet_set_state_callback(
    PerseusNetherNet *handle,
    PerseusStateCallback callback,
    void *user_data
);

int32_t perseus_nethernet_listen(PerseusNetherNet *handle);
void perseus_nethernet_stop(PerseusNetherNet *handle);

int32_t perseus_nethernet_disconnect(
    PerseusNetherNet *handle,
    uint64_t remote_id,
    uint64_t connection_id
);

int32_t perseus_nethernet_send(
    PerseusNetherNet *handle,
    uint64_t remote_id,
    uint64_t connection_id,
    uint8_t channel,
    const uint8_t *data,
    size_t len
);

int32_t perseus_nethernet_send_batch(
    PerseusNetherNet *handle,
    uint64_t remote_id,
    uint64_t connection_id,
    uint8_t channel,
    const PerseusSlice *slices,
    size_t count,
    size_t *sent_out
);

int32_t perseus_nethernet_create_answer(
    PerseusNetherNet *handle,
    uint64_t remote_id,
    uint64_t connection_id,
    const uint8_t *offer,
    size_t offer_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

int32_t perseus_nethernet_get_ports(
    const PerseusNetherNet *handle,
    PerseusPorts *out_ports
);

#ifdef __cplusplus
}
#endif

#endif
