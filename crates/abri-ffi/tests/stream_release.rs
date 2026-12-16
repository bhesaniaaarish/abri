// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The streamed opens of the C interface release nothing before the whole envelope has been
//! verified: `abri_open_fd` (seekable input read twice, other input buffered within the limit),
//! `abri_open_stream` (buffered within the limit) and `abri_open_stream_to_path` (unnamed staging
//! file renamed on success).

use std::ffi::c_int;
use std::ptr;

use abri_ffi::*;

fn engine() -> *mut abri_engine {
    let mut e = ptr::null_mut();
    // SAFETY: valid out pointer.
    assert_eq!(unsafe { abri_engine_new(&mut e) }, ABRI_OK);
    e
}

fn identity(id: &[u8]) -> *mut abri_identity {
    let mut h = ptr::null_mut();
    // SAFETY: valid buffer and out pointer.
    let rc = unsafe { abri_identity_generate(ABRI_PROFILE_COMPACT, id.as_ptr(), id.len(), &mut h) };
    assert_eq!(rc, ABRI_OK);
    h
}

fn public(e: *const abri_engine, id: *const abri_identity) -> Vec<u8> {
    let mut b = abri_buffer {
        ptr: ptr::null_mut(),
        len: 0,
    };
    // SAFETY: valid handles and buffer.
    assert_eq!(unsafe { abri_identity_public(e, id, &mut b) }, ABRI_OK);
    // SAFETY: the buffer holds `len` bytes allocated by the library.
    let v = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    // SAFETY: the buffer came from the library.
    unsafe { abri_buffer_free(&mut b) };
    v
}

struct Feed {
    data: Vec<u8>,
    at: usize,
}

unsafe extern "C" fn read_cb(user: *mut std::ffi::c_void, buf: *mut u8, cap: usize) -> i64 {
    // SAFETY: `user` is a `Feed` that outlives the call; `buf` has `cap` writable bytes.
    let f = unsafe { &mut *(user as *mut Feed) };
    let n = cap.min(f.data.len() - f.at).min(10_000);
    unsafe { std::ptr::copy_nonoverlapping(f.data[f.at..].as_ptr(), buf, n) };
    f.at += n;
    n as i64
}

unsafe extern "C" fn write_cb(user: *mut std::ffi::c_void, buf: *const u8, len: usize) -> c_int {
    // SAFETY: `user` is a `Vec<u8>` that outlives the call; `buf` has `len` readable bytes.
    let v = unsafe { &mut *(user as *mut Vec<u8>) };
    v.extend_from_slice(unsafe { std::slice::from_raw_parts(buf, len) });
    0
}

fn seal(e: *const abri_engine, pubb: &[u8], data: &[u8]) -> Vec<u8> {
    let peers = [abri_slice {
        ptr: pubb.as_ptr(),
        len: pubb.len(),
    }];
    let mut feed = Feed {
        data: data.to_vec(),
        at: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    // SAFETY: valid handles, slices and callbacks.
    let rc = unsafe {
        abri_seal_stream(
            e,
            peers.as_ptr(),
            1,
            c"compact".as_ptr(),
            ptr::null(),
            0,
            Some(read_cb),
            &mut feed as *mut Feed as *mut _,
            Some(write_cb),
            &mut out as *mut Vec<u8> as *mut _,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, ABRI_OK);
    out
}

fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("abri-release-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A stream whose trailer was cut, given to `abri_open_fd` from a file (two passes) and from a
/// pipe (buffered): `out_fd` receives nothing, at 5,000 and at 3,000,000 bytes.
#[cfg(unix)]
#[test]
fn open_fd_writes_nothing_for_a_stream_that_does_not_verify() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let e = engine();
    let id = identity(b"fd");
    let pubb = public(e, id);
    let dir = scratch("fd");
    for size in [5_000usize, 3_000_000] {
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let env = seal(e, &pubb, &data);
        let cut = &env[..env.len() - 36];
        std::fs::write(dir.join("cut"), cut).unwrap();
        std::fs::write(dir.join("env"), &env).unwrap();
        let open = |input: c_int, out: &std::fs::File| {
            let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
            // SAFETY: valid handles and open descriptors.
            unsafe {
                abri_open_fd(
                    e,
                    id,
                    ptr::null(),
                    0,
                    c"compact".as_ptr(),
                    ABRI_OPEN_ALLOW_FIRST_CONTACT,
                    input,
                    out.as_raw_fd(),
                    opened.as_mut_ptr(),
                    ptr::null_mut(),
                )
            }
        };
        // From a regular file: two passes.
        let fin = std::fs::File::open(dir.join("cut")).unwrap();
        let fout = std::fs::File::create(dir.join("out")).unwrap();
        assert_eq!(open(fin.as_raw_fd(), &fout), ABRI_ERR_CRYPTO);
        assert_eq!(
            std::fs::metadata(dir.join("out")).unwrap().len(),
            0,
            "{size}"
        );
        // From a pipe: buffered within the limit.
        let mut child = std::process::Command::new("cat")
            .arg(dir.join("cut"))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pipe = child.stdout.take().unwrap();
        let fout = std::fs::File::create(dir.join("out2")).unwrap();
        assert_eq!(open(pipe.as_raw_fd(), &fout), ABRI_ERR_CRYPTO);
        drop(pipe);
        let _ = child.wait();
        assert_eq!(std::fs::metadata(dir.join("out2")).unwrap().len(), 0);
        // The genuine stream, from a pipe and from a file, after bytes already in the output.
        let mut fout = std::fs::File::create(dir.join("ok")).unwrap();
        fout.write_all(b"HEAD").unwrap();
        let fin = std::fs::File::open(dir.join("env")).unwrap();
        assert_eq!(open(fin.as_raw_fd(), &fout), ABRI_OK);
        let mut want = b"HEAD".to_vec();
        want.extend_from_slice(&data);
        assert_eq!(std::fs::read(dir.join("ok")).unwrap(), want);
    }
    // A pipe longer than the engine's buffer limit is refused before anything is written.
    let small = engine();
    // SAFETY: valid handle.
    assert_eq!(
        unsafe { abri_engine_set_max_envelope(small, 100_000) },
        ABRI_OK
    );
    let data = vec![5u8; 300_000];
    std::fs::write(dir.join("big"), seal(e, &pubb, &data)).unwrap();
    let mut child = std::process::Command::new("cat")
        .arg(dir.join("big"))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pipe = child.stdout.take().unwrap();
    let fout = std::fs::File::create(dir.join("big.out")).unwrap();
    let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
    // SAFETY: as above.
    let rc = unsafe {
        abri_open_fd(
            small,
            id,
            ptr::null(),
            0,
            c"compact".as_ptr(),
            ABRI_OPEN_ALLOW_FIRST_CONTACT,
            pipe.as_raw_fd(),
            fout.as_raw_fd(),
            opened.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    drop(pipe);
    let _ = child.wait();
    assert_eq!(rc, ABRI_ERR_BUFFER);
    assert_eq!(std::fs::metadata(dir.join("big.out")).unwrap().len(), 0);
    // The same file as a seekable descriptor opens: two passes need no buffer.
    let fin = std::fs::File::open(dir.join("big")).unwrap();
    // SAFETY: as above.
    let rc = unsafe {
        abri_open_fd(
            small,
            id,
            ptr::null(),
            0,
            c"compact".as_ptr(),
            ABRI_OPEN_ALLOW_FIRST_CONTACT,
            fin.as_raw_fd(),
            fout.as_raw_fd(),
            opened.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, ABRI_OK);
    assert_eq!(std::fs::read(dir.join("big.out")).unwrap(), data);
    // SAFETY: the handles came from the library.
    unsafe {
        abri_engine_free(small);
        abri_identity_free(id);
        abri_engine_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The callback open hands nothing to the writer for a stream that does not verify, refuses a
/// stream longer than the buffer limit with `ABRI_ERR_BUFFER`, and the path open makes the file
/// appear only on success.
#[test]
fn callback_and_path_opens_release_nothing_unverified() {
    let e = engine();
    let id = identity(b"cb");
    let pubb = public(e, id);
    let data: Vec<u8> = (0..250_000u32).map(|i| (i % 249) as u8).collect();
    let env = seal(e, &pubb, &data);
    let cut = env[..env.len() - 1].to_vec();
    let open_cb = |engine: *const abri_engine, env: &[u8]| {
        let mut feed = Feed {
            data: env.to_vec(),
            at: 0,
        };
        let mut out: Vec<u8> = Vec::new();
        let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
        // SAFETY: valid handles and callbacks.
        let rc = unsafe {
            abri_open_stream(
                engine,
                id,
                ptr::null(),
                0,
                c"compact".as_ptr(),
                ABRI_OPEN_ALLOW_FIRST_CONTACT,
                Some(read_cb),
                &mut feed as *mut Feed as *mut _,
                Some(write_cb),
                &mut out as *mut Vec<u8> as *mut _,
                opened.as_mut_ptr(),
                ptr::null_mut(),
            )
        };
        (rc, out)
    };
    let (rc, out) = open_cb(e, &cut);
    assert_eq!(rc, ABRI_ERR_CRYPTO);
    assert!(out.is_empty());
    let (rc, out) = open_cb(e, &env);
    assert_eq!(rc, ABRI_OK);
    assert_eq!(out, data);
    let small = engine();
    // SAFETY: valid handle.
    assert_eq!(
        unsafe { abri_engine_set_max_envelope(small, 100_000) },
        ABRI_OK
    );
    let (rc, out) = open_cb(small, &env);
    assert_eq!(rc, ABRI_ERR_BUFFER);
    assert!(out.is_empty());

    let dir = scratch("path");
    let target = dir.join("plain.bin");
    let c_target = std::ffi::CString::new(target.to_str().unwrap()).unwrap();
    let open_path = |env: &[u8]| {
        let mut feed = Feed {
            data: env.to_vec(),
            at: 0,
        };
        let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
        let mut len = 0u64;
        // SAFETY: valid handles, callback and path.
        let rc = unsafe {
            abri_open_stream_to_path(
                small,
                id,
                ptr::null(),
                0,
                c"compact".as_ptr(),
                ABRI_OPEN_ALLOW_FIRST_CONTACT,
                Some(read_cb),
                &mut feed as *mut Feed as *mut _,
                c_target.as_ptr(),
                opened.as_mut_ptr(),
                &mut len,
            )
        };
        (rc, len)
    };
    assert_eq!(open_path(&cut).0, ABRI_ERR_CRYPTO);
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    // Above the buffer limit too: a file needs no buffer.
    assert_eq!(open_path(&env), (ABRI_OK, 250_000));
    assert_eq!(std::fs::read(&target).unwrap(), data);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    // SAFETY: the handles came from the library.
    unsafe {
        abri_engine_free(small);
        abri_identity_free(id);
        abri_engine_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The descriptor functions are declared for POSIX only.
#[test]
fn descriptor_functions_are_guarded_in_the_header() {
    let header = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("include/abri.h"),
    )
    .unwrap();
    let guard = header.find("#if !defined(_WIN32)").expect("guard");
    let end = header[guard..].find("#endif").map(|i| i + guard).unwrap();
    for f in ["abri_seal_fd(", "abri_open_fd("] {
        let at = header.find(f).unwrap();
        assert!(at > guard && at < end, "{f} outside the guard");
    }
}

/// An `O_APPEND` output that already holds data keeps that data when `abri_open_fd` fails after
/// writing started. The output error is produced for real: the open runs in a child copy of this
/// test binary under a file-size limit (`ulimit -f`) with SIGXFSZ ignored, so a write past the
/// limit fails with EFBIG part-way through the plaintext.
#[cfg(unix)]
#[test]
fn an_o_append_target_survives_a_failed_open() {
    use std::os::fd::AsRawFd;
    const CHILD: &str = "ABRI_M9_ROLLBACK_CHILD";
    const PRE: usize = 4096;
    if let Some(dir) = std::env::var_os(CHILD) {
        // Child: open under the file-size limit set by the parent's shell.
        let dir = std::path::PathBuf::from(dir);
        let raw = std::fs::read(dir.join("id")).unwrap();
        let e = engine();
        let mut id = ptr::null_mut();
        // SAFETY: valid buffer and out pointer.
        let rc = unsafe { abri_identity_from_bytes(raw.as_ptr(), raw.len(), &mut id) };
        assert_eq!(rc, ABRI_OK);
        let fin = std::fs::File::open(dir.join("env")).unwrap();
        let fout = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("target"))
            .unwrap();
        let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
        // SAFETY: valid handles and open descriptors.
        let rc = unsafe {
            abri_open_fd(
                e,
                id,
                ptr::null(),
                0,
                c"compact".as_ptr(),
                ABRI_OPEN_ALLOW_FIRST_CONTACT,
                fin.as_raw_fd(),
                fout.as_raw_fd(),
                opened.as_mut_ptr(),
                ptr::null_mut(),
            )
        };
        // The write past the limit must fail the call (ABRI_ERR_IO, or ABRI_ERR_ROLLBACK if the
        // rollback itself failed, which the parent then also detects through the file content).
        assert_ne!(rc, ABRI_OK, "the size limit did not stop the write");
        // SAFETY: handles from the library.
        unsafe {
            abri_identity_free(id);
            abri_engine_free(e);
        }
        return;
    }
    // Parent: prepare a sealed stream, the identity and an O_APPEND target holding PRE bytes.
    let e = engine();
    let id = identity(b"m9");
    let pubb = public(e, id);
    let dir = scratch("m9-append");
    let data: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.join("env"), seal(e, &pubb, &data)).unwrap();
    let mut b = abri_buffer {
        ptr: ptr::null_mut(),
        len: 0,
    };
    // SAFETY: valid handle and buffer.
    assert_eq!(unsafe { abri_identity_to_bytes(id, &mut b) }, ABRI_OK);
    // SAFETY: the buffer holds `len` bytes allocated by the library.
    let raw = unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec();
    // SAFETY: the buffer came from the library.
    unsafe { abri_buffer_free(&mut b) };
    std::fs::write(dir.join("id"), &raw).unwrap();
    let mut pre = b"PRE-EXISTING".to_vec();
    pre.resize(PRE, b'.');
    std::fs::write(dir.join("target"), &pre).unwrap();
    // `ulimit -f 16` is 16 blocks: 8,192 bytes (512-byte blocks, POSIX) or 16,384 (bash outside
    // POSIX mode). Either is above PRE and far below the 200,000-byte plaintext. An ignored
    // signal stays ignored across exec, so the child sees EFBIG instead of being killed.
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 16 || exit 97; exec \"$0\" --exact an_o_append_target_survives_a_failed_open --test-threads=1 --nocapture")
        .arg(std::env::current_exe().unwrap())
        .env(CHILD, &dir)
        .status()
        .unwrap();
    assert!(status.success(), "child failed: {status:?}");
    let after = std::fs::read(dir.join("target")).unwrap();
    assert_eq!(
        after.len(),
        PRE,
        "the target was not restored to its length at the call"
    );
    assert_eq!(after, pre, "pre-existing bytes were lost");
    // SAFETY: handles from the library.
    unsafe {
        abri_identity_free(id);
        abri_engine_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
