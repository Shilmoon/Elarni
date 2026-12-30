//go:build ios

package memory

/*
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <os/proc.h>
#include <stdint.h>
#include <string.h>

// The footprint counts against 50 MiB in a packet tunnel extension. An app has another limit, which nothing tells.
static uint64_t elarni_available(void) {
	size_t left = os_proc_available_memory();
	if (left > 0) return left;
	char path[4096];
	uint32_t size = sizeof(path);
	task_vm_info_data_t info;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	if (_NSGetExecutablePath(path, &size) != 0 || strstr(path, ".appex/") == NULL ||
	    task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) != KERN_SUCCESS) return UINT64_MAX;
	uint64_t limit = 50ull << 20;
	return info.phys_footprint < limit ? limit - info.phys_footprint : 0;
}
*/
import "C"

// Available is how many bytes iOS lets the process still take: more than it could use where iOS does not tell.
func Available() uint64 { return uint64(C.elarni_available()) }
