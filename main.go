package main

/*
#include "cabi.h"

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);
*/
import "C"

import (
	"encoding/json"
	"errors"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// cgo's C.GoBytes takes a signed C int
const maxRPCBytes = (1 << 31) - 1

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if host == nil || host.abi_version != C.uint32_t(pluginabi.ABIVersion) || plugin == nil {
		return 1
	}
	storeHost(host)
	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.cliproxyPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, size C.size_t, response *C.cliproxy_buffer) (result C.int) {
	if response == nil {
		return 1
	}
	response.ptr = nil
	response.len = 0
	// a panic must fail the call, never return an empty decision the host
	// could read as "nothing to exclude"
	defer func() {
		if recover() != nil {
			if response.ptr != nil {
				C.free(response.ptr)
				response.ptr = nil
				response.len = 0
			}
			writeResponse(response, failure(errPanic))
			result = 1
		}
	}()
	if method == nil || size > maxRPCBytes || (size > 0 && request == nil) {
		writeResponse(response, failure(errProtocol))
		return 1
	}
	var data []byte
	if size > 0 {
		data = C.GoBytes(unsafe.Pointer(request), C.int(size))
	}
	raw, err := runtimePlugin.handle(C.GoString(method), data)
	if err != nil {
		writeResponse(response, failure(err))
		return 1
	}
	if !writeResponse(response, raw) {
		return 1
	}
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	defer func() { _ = recover() }()
	_, _ = runtimePlugin.handle(pluginabi.MethodPluginShutdown, nil)
}

var errPanic = errors.New("account-scope: internal error")

func failure(err error) []byte {
	code := "account_scope_error"
	if errors.Is(err, errPanic) {
		code = "account_scope_panic"
	}
	raw, _ := json.Marshal(pluginabi.Envelope{OK: false, Error: &pluginabi.Error{Code: code, Message: err.Error(), HTTPStatus: 503}})
	return raw
}

func writeResponse(response *C.cliproxy_buffer, raw []byte) bool {
	if response == nil || len(raw) == 0 {
		return false
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return false
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
	return true
}
