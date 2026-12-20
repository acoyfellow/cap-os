extern "cap" fn cap_open(path_ptr: [*]const u8, path_len: u32, rights: u32) i32;
extern "cap" fn cap_read(fd: i32, buf_ptr: [*]u8, buf_len: u32) i32;
extern "cap" fn cap_write(fd: i32, buf_ptr: [*]const u8, buf_len: u32) i32;
extern "cap" fn cap_close(fd: i32) i32;
extern "cap" fn cap_is_tainted(fd: i32) i32;

const RIGHT_READ: u32 = 1;
const RIGHT_WRITE: u32 = 2;
const EPERM: i32 = -1;
const EACCES: i32 = -13;

var proc_tainted: u32 = 0;
var io_buf: [512]u8 = undefined;

export fn cap_abi_version() u32 {
    return 1;
}

export fn cap_reset() void {
    proc_tainted = 0;
}

export fn cap_check_rights(held: u32, needed: u32, is_net: u32) i32 {
    if ((held & needed) != needed) return EACCES;
    if (proc_tainted != 0 and is_net != 0) return EPERM;
    return 0;
}

export fn cap_copy_file(
    src_ptr: [*]const u8,
    src_len: u32,
    dst_ptr: [*]const u8,
    dst_len: u32,
    dst_is_net: u32,
) i32 {
    const sfd = cap_open(src_ptr, src_len, RIGHT_READ);
    if (sfd < 0) return sfd;
    defer _ = cap_close(sfd);

    if (cap_is_tainted(sfd) != 0) {
        proc_tainted = 1;
    }
    if (proc_tainted != 0 and dst_is_net != 0) {
        return EPERM;
    }

    const n = cap_read(sfd, &io_buf, io_buf.len);
    if (n < 0) return n;

    const dfd = cap_open(dst_ptr, dst_len, RIGHT_WRITE);
    if (dfd < 0) return dfd;
    defer _ = cap_close(dfd);

    return cap_write(dfd, &io_buf, @intCast(n));
}

export fn cap_alloc_buf() [*]u8 {
    return &io_buf;
}
