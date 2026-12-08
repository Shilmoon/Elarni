package main

/*
#include <stdlib.h>

typedef void (*core_listener)(void);
static void call_core_listener(core_listener listener) { listener(); }
*/
import "C"

import (
	"log"
	"runtime/debug"
	"unsafe"

	libXray "github.com/xtls/libxray"
	"github.com/xtls/libxray/xray"
)

func main() {}

//export CGoInvoke
func CGoInvoke(requestJSON *C.char) (result *C.char) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("CGoInvoke recovered panic (%T): %v\n%s", recovered, recovered, debug.Stack())
			result = C.CString(`{"success":false,"data":null,"error":"internal_error"}`)
		}
	}()
	if requestJSON == nil {
		return C.CString(`{"success":false,"data":null,"error":"invalid_request"}`)
	}
	text := C.GoString(requestJSON)
	return C.CString(libXray.Invoke(text))
}

// CGoSetCoreListener sets what is called when the running core changed by itself (xray.SetCoreListener);
// NULL removes it. The call carries nothing and comes on a thread of the Go runtime.
//
//export CGoSetCoreListener
func CGoSetCoreListener(listener C.core_listener) {
	if listener == nil {
		xray.SetCoreListener(nil)
		return
	}
	xray.SetCoreListener(func() { C.call_core_listener(listener) })
}

//export CGoFree
func CGoFree(value *C.char) {
	C.free(unsafe.Pointer(value))
}
