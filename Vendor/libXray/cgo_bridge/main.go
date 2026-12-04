package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	libXray "github.com/xtls/libxray"
)

func main() {}

//export CGoInvoke
func CGoInvoke(requestJSON *C.char) (result *C.char) {
	defer func() {
		if recover() != nil {
			result = C.CString(`{"success":false,"data":null,"error":"internal_error"}`)
		}
	}()
	if requestJSON == nil {
		return C.CString(`{"success":false,"data":null,"error":"invalid_request"}`)
	}
	text := C.GoString(requestJSON)
	return C.CString(libXray.Invoke(text))
}

//export CGoFree
func CGoFree(value *C.char) {
	C.free(unsafe.Pointer(value))
}
