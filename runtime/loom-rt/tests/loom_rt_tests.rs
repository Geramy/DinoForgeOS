use runtime_loom_rt::{
    AppleM5DispatchPacket, AqlDispatchPacket, HSA_PACKET_BARRIER_BIT,
    HSA_PACKET_TYPE_KERNEL_DISPATCH, HsaAqlDispatchPacket, LOOM_MAGIC, LOOM_OP_FILL, LOOM_OP_SAXPY,
    LOOM_OP_VEC_ADD, LOOM_VERSION_1, LoomBackend, LoomCodeHeader, LoomCodeObject, LoomKernArgs,
    crc32c_sw, encode_dispatch_packet,
};

#[test]
fn opcode_ids_match_rocjitsu_loom_gfx_and_builder() {
    assert_eq!(LOOM_OP_VEC_ADD, 1);
    assert_eq!(LOOM_OP_FILL, 2);
    assert_eq!(LOOM_OP_SAXPY, 3);
}

#[test]
fn abi_struct_sizes_are_exact() {
    assert_eq!(core::mem::size_of::<LoomCodeHeader>(), 64);
    assert_eq!(core::mem::size_of::<HsaAqlDispatchPacket>(), 64);
    assert_eq!(core::mem::size_of::<AqlDispatchPacket>(), 64);
    assert_eq!(core::mem::size_of::<LoomKernArgs>(), 40);
    assert_eq!(core::mem::size_of::<AppleM5DispatchPacket>(), 64);
}

#[test]
fn encode_dispatch_packet_serializes_amd_and_apple_packets() {
    let mut amd_bytes = [0u8; 64];
    encode_dispatch_packet(
        LoomBackend::AmdHsaAql,
        0x0001_0004_0000,
        0x0001_0008_0000,
        1024,
        64,
        0x0001_000C_0000,
        &mut amd_bytes,
    );
    let amd_pkt = unsafe {
        core::ptr::read_unaligned(amd_bytes.as_ptr() as *const HsaAqlDispatchPacket)
    };
    assert_eq!(amd_pkt.header, HSA_PACKET_TYPE_KERNEL_DISPATCH);
    assert_eq!(amd_pkt.kernel_object, 0x0001_0004_0000);
    assert_eq!(amd_pkt.kernarg_address, 0x0001_0008_0000);
    assert_eq!(amd_pkt.grid_size_x, 1024);
    assert_eq!(amd_pkt.workgroup_size_x, 64);
    assert_eq!(amd_pkt.completion_signal, 0x0001_000C_0000);

    let mut m5_bytes = [0u8; 64];
    encode_dispatch_packet(
        LoomBackend::AppleM5Agx,
        0x0010_0004_0000,
        0x0010_0008_0000,
        512,
        32,
        0x0010_000C_0000,
        &mut m5_bytes,
    );
    let m5_pkt = unsafe {
        core::ptr::read_unaligned(m5_bytes.as_ptr() as *const AppleM5DispatchPacket)
    };
    assert_eq!(m5_pkt.usc_shader_iova, 0x0010_0004_0000);
    assert_eq!(m5_pkt.uniform_buf_iova, 0x0010_0008_0000);
    assert_eq!(m5_pkt.grid_dim, [512, 1, 1]);
    assert_eq!(m5_pkt.threadgroup_dim, [32, 1, 1]);
    assert_eq!(m5_pkt.simdgroup_size, 32);
}

#[test]
fn loom_code_object_parse_valid_and_invalid() {
    let payload = [0xDEu8, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44];
    let mut isa = [0u8; 16];
    isa[..7].copy_from_slice(b"gfx1151");

    let hdr = LoomCodeHeader {
        magic: LOOM_MAGIC,
        version: LOOM_VERSION_1,
        target_isa: isa,
        op_id: LOOM_OP_VEC_ADD,
        workgroup_x: 64,
        workgroup_y: 1,
        workgroup_z: 1,
        vgpr_count: 16,
        sgpr_count: 8,
        _pad: 0,
        code_size: payload.len() as u32,
        crc32c: crc32c_sw(&payload),
        _reserved: [0; 16],
    };

    let mut blob = [0u8; 72];
    blob[..64].copy_from_slice(&hdr.to_bytes());
    blob[64..72].copy_from_slice(&payload);

    let obj = LoomCodeObject::parse(&blob).expect("valid LOOM code object");
    assert_eq!(obj.header, hdr);
    assert_eq!(obj.code, &payload);
    assert_eq!(obj.target_isa(), "gfx1151");

    // Corrupted payload must fail CRC32C verification
    let mut bad_crc = blob;
    bad_crc[65] ^= 0xFF;
    assert!(LoomCodeObject::parse(&bad_crc).is_none());

    // Bad magic must fail
    let mut bad_magic = blob;
    bad_magic[0] = b'X';
    assert!(LoomCodeObject::parse(&bad_magic).is_none());

    // Unsupported version must fail
    let mut bad_ver = blob;
    bad_ver[4..8].copy_from_slice(&2u32.to_le_bytes());
    assert!(LoomCodeObject::parse(&bad_ver).is_none());

    // Truncated code payload must fail
    assert!(LoomCodeObject::parse(&blob[..68]).is_none());
    // Truncated header must fail
    assert!(LoomCodeObject::parse(&blob[..32]).is_none());

    // Zero CRC32C skips checksum verification
    let mut zero_crc_hdr = hdr;
    zero_crc_hdr.crc32c = 0;
    let mut zero_crc_blob = [0u8; 72];
    zero_crc_blob[..64].copy_from_slice(&zero_crc_hdr.to_bytes());
    zero_crc_blob[64..72].copy_from_slice(&payload);
    assert!(LoomCodeObject::parse(&zero_crc_blob).is_some());
}

#[test]
fn aql_packet_and_kernargs_builders() {
    let pkt = HsaAqlDispatchPacket::new_1d(0x1000_0000, 0x2000_0000, 1024, 64, 0x3000_0000)
        .with_barrier()
        .with_segments(128, 4096);
    assert_eq!(
        pkt.header,
        HSA_PACKET_TYPE_KERNEL_DISPATCH | HSA_PACKET_BARRIER_BIT
    );
    assert_eq!(pkt.setup, 1);
    assert_eq!(pkt.workgroup_size_x, 64);
    assert_eq!(pkt.grid_size_x, 1024);
    assert_eq!(pkt.private_segment_size, 128);
    assert_eq!(pkt.group_segment_size, 4096);
    assert_eq!(pkt.kernel_object, 0x1000_0000);
    assert_eq!(pkt.kernarg_address, 0x2000_0000);
    assert_eq!(pkt.completion_signal, 0x3000_0000);

    let args = LoomKernArgs {
        op: LOOM_OP_FILL,
        count: 64_000,
        buf_a_iova: 0,
        buf_b_iova: 0,
        buf_out_iova: 0x0001_0004_0000,
        scalar0: 0x1122_33FF,
        scalar1: 0,
    };
    let words = args.to_words();
    assert_eq!(words[0], (LOOM_OP_FILL as u64) | (64_000u64 << 32));
    assert_eq!(words[1], 0);
    assert_eq!(words[2], 0);
    assert_eq!(words[3], 0x0001_0004_0000);
    assert_eq!(words[4], 0x1122_33FF);
}
