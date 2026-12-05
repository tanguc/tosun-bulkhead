#include "cabi.h"

// cgo cannot call C function pointers directly, so host callbacks go through here

int cpa_host_call(const cliproxy_host_api* host, const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	if (host == NULL || host->call == NULL || host->host_ctx == NULL) {
		return 1;
	}
	return host->call(host->host_ctx, method, request, request_len, response);
}

void cpa_host_free(const cliproxy_host_api* host, void* ptr, size_t len) {
	if (host == NULL || host->free_buffer == NULL || ptr == NULL) {
		return;
	}
	host->free_buffer(ptr, len);
}
