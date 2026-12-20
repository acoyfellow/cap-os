// cap-os kernel (Zig 0.16.0, wasm32-freestanding) — ABI cap-os-v2
//
// Security invariants (enforced here AND independently by the host cap layer):
//   * Taint is sticky for the lifetime of the instance. There is no guest-callable
//     reset; only the host can clear it by discarding the instance.
//   * "Is this a network path?" is derived from the canonical path (/mnt/net or
//     /mnt/net/...), never from a guest-supplied flag. Once tainted, ALL network
//     access (both reads/GET and writes/POST) is blocked with -EPERM.
//   * Paths must be absolute, <= MAX_PATH, in-bounds, outside io_buf, and contain
//     no empty, "." or ".." segments, ASCII control bytes (<0x20, 0x7f), or '\\'.
//   * Host return values are distrusted: negative results propagate, oversized
//     results fail closed with -EIO.
extern "cap" fn cap_open(path_ptr: [*]const u8, path_len: u32, rights: u32) i32;
extern "cap" fn cap_read(fd: i32, buf_ptr: [*]u8, buf_len: u32) i32;
extern "cap" fn cap_write(fd: i32, buf_ptr: [*]const u8, buf_len: u32) i32;
extern "cap" fn cap_close(fd: i32) i32;
extern "cap" fn cap_is_tainted(fd: i32) i32;

const RIGHT_READ: u32 = 1;
const RIGHT_WRITE: u32 = 2;
const RIGHTS_MASK: u32 = RIGHT_READ | RIGHT_WRITE;
const MAX_PATH: u32 = 256;

const EPERM: i32 = -1;
const EIO: i32 = -5;
const EACCES: i32 = -13;
const EFAULT: i32 = -14;
const EINVAL: i32 = -22;
const ENAMETOOLONG: i32 = -36;

var proc_tainted: u32 = 0;
var io_buf: [512]u8 = undefined;
var path_buf: [512]u8 = undefined;

export fn cap_abi_version() u32 {
    return 2;
}

/// Read-only view of the sticky taint latch (0 = clean, 1 = tainted).
export fn cap_proc_tainted() u32 {
    return proc_tainted;
}

fn checkPath(ptr: [*]const u8, len: u32) i32 {
    if (len == 0) return EINVAL;
    if (len > MAX_PATH) return ENAMETOOLONG;
    const mem: u64 = @as(u64, @wasmMemorySize(0)) * 65536;
    const p: u64 = @intFromPtr(ptr);
    if (p > mem or @as(u64, len) > mem - p) return EFAULT;
    const io_lo: u64 = @intFromPtr(&io_buf);
    const io_hi: u64 = io_lo + io_buf.len;
    if (p < io_hi and p + len > io_lo) return EFAULT;

    if (ptr[0] != '/') return EACCES;
    var seg_start: u32 = 1;
    var i: u32 = 1;
    while (i <= len) : (i += 1) {
        if (i == len or ptr[i] == '/') {
            const seg_len = i - seg_start;
            if (seg_len == 0) return EACCES;
            if (ptr[seg_start] == '.' and (seg_len == 1 or (seg_len == 2 and ptr[seg_start + 1] == '.'))) return EACCES;
            seg_start = i + 1;
        } else if (ptr[i] < 0x20 or ptr[i] == 0x7f or ptr[i] == '\\') {
            return EACCES;
        }
    }
    return 0;
}

fn isNet(ptr: [*]const u8, len: u32) bool {
    const pre = "/mnt/net";
    if (len < pre.len) return false;
    for (pre, 0..) |c, k| if (ptr[k] != c) return false;
    return len == pre.len or ptr[pre.len] == '/';
}

/// Pure policy query. The network bit is derived from the path, not supplied.
export fn cap_check_rights(held: u32, needed: u32, path_ptr: [*]const u8, path_len: u32) i32 {
    if (needed == 0 or (needed & ~RIGHTS_MASK) != 0 or (held & ~RIGHTS_MASK) != 0) return EINVAL;
    const r = checkPath(path_ptr, path_len);
    if (r < 0) return r;
    if ((held & needed) != needed) return EACCES;
    if (proc_tainted != 0 and isNet(path_ptr, path_len)) return EPERM;
    return 0;
}

export fn cap_copy_file(src_ptr: [*]const u8, src_len: u32, dst_ptr: [*]const u8, dst_len: u32) i32 {
    var r = checkPath(src_ptr, src_len);
    if (r < 0) return r;
    r = checkPath(dst_ptr, dst_len);
    if (r < 0) return r;
    const net = isNet(src_ptr, src_len) or isNet(dst_ptr, dst_len);
    if (proc_tainted != 0 and net) return EPERM;

    const sfd = cap_open(src_ptr, src_len, RIGHT_READ);
    if (sfd < 0) return sfd;
    // Any non-zero answer (including a host error) latches taint: fail closed.
    if (cap_is_tainted(sfd) != 0) proc_tainted = 1;
    if (proc_tainted != 0 and net) {
        _ = cap_close(sfd);
        return EPERM;
    }
    const n = cap_read(sfd, &io_buf, io_buf.len);
    _ = cap_close(sfd);
    if (n < 0) return n;
    if (n > io_buf.len) return EIO;

    const dfd = cap_open(dst_ptr, dst_len, RIGHT_WRITE);
    if (dfd < 0) return dfd;
    const w = cap_write(dfd, &io_buf, @intCast(n));
    _ = cap_close(dfd);
    if (w < 0) return w;
    if (w > n) return EIO;
    return w;
}

/// Data buffer (paths placed here are rejected with -EFAULT).
export fn cap_alloc_buf() [*]u8 {
    return &io_buf;
}

/// Scratch area for staging path strings.
export fn cap_path_buf() [*]u8 {
    return &path_buf;
}
