#include <stdint.h>

__attribute__((import_module("cap"), import_name("cap_open")))
extern int32_t cap_open(const uint8_t *path_ptr, uint32_t path_len, uint32_t rights);
__attribute__((import_module("cap"), import_name("cap_read")))
extern int32_t cap_read(int32_t fd, uint8_t *buf_ptr, uint32_t buf_len);
__attribute__((import_module("cap"), import_name("cap_write")))
extern int32_t cap_write(int32_t fd, const uint8_t *buf_ptr, uint32_t buf_len);
__attribute__((import_module("cap"), import_name("cap_close")))
extern int32_t cap_close(int32_t fd);
__attribute__((import_module("cap"), import_name("cap_is_tainted")))
extern int32_t cap_is_tainted(int32_t fd);

static uint32_t proc_tainted = 0;
static uint8_t io_buf[512];

__attribute__((export_name("cap_abi_version")))
uint32_t cap_abi_version(void) { return 1; }

__attribute__((export_name("cap_reset")))
void cap_reset(void) { proc_tainted = 0; }

__attribute__((export_name("cap_check_rights")))
int32_t cap_check_rights(uint32_t held, uint32_t needed, uint32_t is_net) {
  if ((held & needed) != needed) return -13;
  if (proc_tainted && is_net) return -1;
  return 0;
}

__attribute__((export_name("cap_copy_file")))
int32_t cap_copy_file(const uint8_t *src_ptr, uint32_t src_len,
                      const uint8_t *dst_ptr, uint32_t dst_len,
                      uint32_t dst_is_net) {
  int32_t sfd = cap_open(src_ptr, src_len, 1);
  if (sfd < 0) return sfd;
  if (cap_is_tainted(sfd) != 0) proc_tainted = 1;
  if (proc_tainted && dst_is_net) {
    cap_close(sfd);
    return -1;
  }
  int32_t n = cap_read(sfd, io_buf, sizeof(io_buf));
  cap_close(sfd);
  if (n < 0) return n;
  int32_t dfd = cap_open(dst_ptr, dst_len, 2);
  if (dfd < 0) return dfd;
  int32_t w = cap_write(dfd, io_buf, (uint32_t)n);
  cap_close(dfd);
  return w;
}

__attribute__((export_name("cap_alloc_buf")))
uint8_t *cap_alloc_buf(void) { return io_buf; }
