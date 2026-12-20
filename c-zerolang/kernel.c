/* cap-os kernel (C, zig cc -target wasm32-freestanding -Oz) — ABI cap-os-v2
 * Same invariants as zig/kernel.zig: sticky taint with no guest reset, network
 * access (read OR write) derived from the canonical path (never a guest flag),
 * strict path validation (no traversal, control chars, or io_buf overlap),
 * distrust of host return values. */
#include <stdint.h>

#define IMPORT(n) __attribute__((import_module("cap"), import_name(#n)))
#define EXPORT(n) __attribute__((export_name(#n)))

IMPORT(cap_open) extern int32_t cap_open(const uint8_t *path_ptr, uint32_t path_len, uint32_t rights);
IMPORT(cap_read) extern int32_t cap_read(int32_t fd, uint8_t *buf_ptr, uint32_t buf_len);
IMPORT(cap_write) extern int32_t cap_write(int32_t fd, const uint8_t *buf_ptr, uint32_t buf_len);
IMPORT(cap_close) extern int32_t cap_close(int32_t fd);
IMPORT(cap_is_tainted) extern int32_t cap_is_tainted(int32_t fd);

#define RIGHT_READ 1u
#define RIGHT_WRITE 2u
#define RIGHTS_MASK 3u
#define MAX_PATH 256u
#define EPERM (-1)
#define EIO (-5)
#define EACCES (-13)
#define EFAULT (-14)
#define EINVAL (-22)
#define ENAMETOOLONG (-36)

static uint32_t proc_tainted = 0;
static uint8_t io_buf[512];
static uint8_t path_buf[512];

EXPORT(cap_abi_version) uint32_t cap_abi_version(void) { return 2; }
EXPORT(cap_proc_tainted) uint32_t cap_proc_tainted(void) { return proc_tainted; }

static int32_t check_path(const uint8_t *ptr, uint32_t len) {
  if (len == 0) return EINVAL;
  if (len > MAX_PATH) return ENAMETOOLONG;
  uint64_t mem = (uint64_t)__builtin_wasm_memory_size(0) * 65536u;
  uint64_t p = (uint64_t)(uintptr_t)ptr;
  if (p > mem || (uint64_t)len > mem - p) return EFAULT;
  uint64_t lo = (uint64_t)(uintptr_t)io_buf, hi = lo + sizeof(io_buf);
  if (p < hi && p + len > lo) return EFAULT;
  if (ptr[0] != '/') return EACCES;
  uint32_t seg = 1;
  for (uint32_t i = 1; i <= len; i++) {
    if (i == len || ptr[i] == '/') {
      uint32_t sl = i - seg;
      if (sl == 0) return EACCES;
      if (ptr[seg] == '.' && (sl == 1 || (sl == 2 && ptr[seg + 1] == '.'))) return EACCES;
      seg = i + 1;
    } else if (ptr[i] < 0x20 || ptr[i] == 0x7f || ptr[i] == '\\') {
      return EACCES;
    }
  }
  return 0;
}

static int is_net(const uint8_t *ptr, uint32_t len) {
  static const char pre[] = "/mnt/net";
  if (len < 8) return 0;
  for (uint32_t k = 0; k < 8; k++) if (ptr[k] != (uint8_t)pre[k]) return 0;
  return len == 8 || ptr[8] == '/';
}

EXPORT(cap_check_rights)
int32_t cap_check_rights(uint32_t held, uint32_t needed, const uint8_t *path_ptr, uint32_t path_len) {
  if (needed == 0 || (needed & ~RIGHTS_MASK) || (held & ~RIGHTS_MASK)) return EINVAL;
  int32_t r = check_path(path_ptr, path_len);
  if (r < 0) return r;
  if ((held & needed) != needed) return EACCES;
  if (proc_tainted && is_net(path_ptr, path_len)) return EPERM;
  return 0;
}

EXPORT(cap_copy_file)
int32_t cap_copy_file(const uint8_t *src_ptr, uint32_t src_len,
                      const uint8_t *dst_ptr, uint32_t dst_len) {
  int32_t r = check_path(src_ptr, src_len);
  if (r < 0) return r;
  r = check_path(dst_ptr, dst_len);
  if (r < 0) return r;
  int net = is_net(src_ptr, src_len) || is_net(dst_ptr, dst_len);
  if (proc_tainted && net) return EPERM;

  int32_t sfd = cap_open(src_ptr, src_len, RIGHT_READ);
  if (sfd < 0) return sfd;
  if (cap_is_tainted(sfd) != 0) proc_tainted = 1; /* host error also latches */
  if (proc_tainted && net) { cap_close(sfd); return EPERM; }
  int32_t n = cap_read(sfd, io_buf, sizeof(io_buf));
  cap_close(sfd);
  if (n < 0) return n;
  if ((uint32_t)n > sizeof(io_buf)) return EIO;

  int32_t dfd = cap_open(dst_ptr, dst_len, RIGHT_WRITE);
  if (dfd < 0) return dfd;
  int32_t w = cap_write(dfd, io_buf, (uint32_t)n);
  cap_close(dfd);
  if (w < 0) return w;
  if (w > n) return EIO;
  return w;
}

EXPORT(cap_alloc_buf) uint8_t *cap_alloc_buf(void) { return io_buf; }
EXPORT(cap_path_buf) uint8_t *cap_path_buf(void) { return path_buf; }
