#ifndef TOSUN_BULKHEAD_CABI_H
#define TOSUN_BULKHEAD_CABI_H

#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} tosun_buffer;

typedef int (*tosun_host_call_fn)(void*, const char*, const uint8_t*, size_t, tosun_buffer*);
typedef void (*tosun_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	tosun_host_call_fn call;
	tosun_host_free_fn free_buffer;
} tosun_host_api;

typedef int (*tosun_plugin_call_fn)(char*, uint8_t*, size_t, tosun_buffer*);
typedef void (*tosun_plugin_free_fn)(void*, size_t);
typedef void (*tosun_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	tosun_plugin_call_fn call;
	tosun_plugin_free_fn free_buffer;
	tosun_plugin_shutdown_fn shutdown;
} tosun_plugin_api;

int tosun_host_call(const tosun_host_api* host, const char* method, const uint8_t* request, size_t request_len, tosun_buffer* response);
void tosun_host_free(const tosun_host_api* host, void* ptr, size_t len);

#endif
