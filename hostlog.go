package main

/*
#include "cabi.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// copy of the host API table handed to cliproxy_plugin_init, in C memory
var hostAPI atomic.Pointer[C.cliproxy_host_api]

func storeHost(host *C.cliproxy_host_api) {
	if host == nil {
		return
	}
	copied := (*C.cliproxy_host_api)(C.malloc(C.size_t(unsafe.Sizeof(C.cliproxy_host_api{}))))
	if copied == nil {
		return
	}
	*copied = *host
	// the previous copy is leaked on purpose: a concurrent logger may still read it
	hostAPI.Store(copied)
}

type hostLogRequest struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level"`
	Message        string         `json:"message"`
	Fields         map[string]any `json:"fields,omitempty"`
}

// hostLog writes through the gateway's logger (host.log) so lines carry the
// request ID, and falls back to stderr when the host refuses the callback
func hostLog(level, message, callbackID string, fields map[string]any) {
	fields["plugin"] = "account-scope"
	raw, err := json.Marshal(hostLogRequest{HostCallbackID: callbackID, Level: level, Message: message, Fields: fields})
	if err == nil && callHost(pluginabi.MethodHostLog, raw) {
		return
	}
	line, _ := json.Marshal(fields)
	fmt.Fprintf(os.Stderr, "%s %s %s\n", level, message, line)
}

func callHost(method string, request []byte) bool {
	host := hostAPI.Load()
	if host == nil {
		return false
	}
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	var cReq unsafe.Pointer
	if len(request) > 0 {
		cReq = C.CBytes(request)
		defer C.free(cReq)
	}
	var resp C.cliproxy_buffer
	rc := C.cpa_host_call(host, cMethod, (*C.uint8_t)(cReq), C.size_t(len(request)), &resp)
	okEnvelope := false
	if resp.ptr != nil {
		var env pluginabi.Envelope
		okEnvelope = json.Unmarshal(C.GoBytes(resp.ptr, C.int(resp.len)), &env) == nil && env.OK
		C.cpa_host_free(host, resp.ptr, resp.len)
	}
	return rc == 0 && (okEnvelope || resp.ptr == nil)
}
