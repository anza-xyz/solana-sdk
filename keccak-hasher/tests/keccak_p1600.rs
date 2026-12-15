//! Known-answer tests for [`keccak_p1600`]: full-state vectors from XKCP, and
//! sponge vectors from RFC 9861 (TurboSHAKE, 12 rounds) and NIST CAVP (SHAKE,
//! 24 rounds) computed with a sponge built on [`keccak_p1600`].
//!
//! The off-chain implementation needs the `keccak` feature.
#![cfg(feature = "keccak")]

use {
    solana_keccak_hasher::{keccak_p1600, InvalidRounds, Rounds, KECCAK_P1600_STATE_LANES},
    test_case::test_case,
};

/// The rate in bytes of the 128-bit security sponges (SHAKE128, TurboSHAKE128).
const SECURITY_128: usize = 168;
/// The rate in bytes of the 256-bit security sponges (SHAKE256, TurboSHAKE256).
const SECURITY_256: usize = 136;

// Known-answer values for Keccak-f[1600] applied to the all-zero state, from
// the XKCP test vectors
// (tests/TestVectors/KeccakF-1600-IntermediateValues.txt), laid out as in the
// source: row `y` holds lanes `A[0..5, y]`.
//
// State after rounds 0..=11 of Keccak-f[1600] on the all-zero state.
#[rustfmt::skip]
const KECCAK_P1600_ZERO_STATE_AFTER_ROUND_11: [u64; 25] = [
    0x4089b1d2ef5d3a26, 0x8409f6c9be239ecb, 0x12657d5a4568ead5, 0x4d9f3e32387e66d3, 0x3be7f6680bb1c847,
    0x61ed7fb0ce6ca6af, 0x3671348a3fbd6487, 0x81e9f633f01dcf03, 0xab5eefa38e5546d9, 0x8298d4e430062494,
    0x3229e84a8e1704c2, 0x56f221867a1b3140, 0xdb7043cf08757bb2, 0x52de6de69935b888, 0x98a1c2d38194eda1,
    0x9af85d4549fb53c7, 0x667e09de6b59e740, 0xc08877b3d1a7a9f3, 0x5da108d19209739f, 0xe0e096ffe4ff71ea,
    0x77badafbfd43d602, 0x50a13329b93c785f, 0xf8ae145adffbe076, 0x366d5164bb8f0bb5, 0x438298aa08f16a54,
];
// Keccak-f[1600] (24 rounds) of the all-zero state.
#[rustfmt::skip]
const KECCAK_F1600_ZERO_STATE: [u64; 25] = [
    0xf1258f7940e1dde7, 0x84d5ccf933c0478a, 0xd598261ea65aa9ee, 0xbd1547306f80494d, 0x8b284e056253d057,
    0xff97a42d7f8e6fd4, 0x90fee5a0a44647c4, 0x8c5bda0cd6192e76, 0xad30a6f71b19059c, 0x30935ab7d08ffc64,
    0xeb5aa93f2317d635, 0xa9a6e6260d712103, 0x81a57c16dbcf555f, 0x43b831cd0347c826, 0x01f22f1a11a5569f,
    0x05e5635a21d9ae61, 0x64befef28cc970f2, 0x613670957bc46611, 0xb87c5a554fd00ecb, 0x8c3ee88a1ccf32c8,
    0x940c7922ae3a2614, 0x1841f924a2c509e4, 0x16f53526e70465c2, 0x75f644e97f30a13b, 0xeaf1ff7b5ceca249,
];
// Keccak-f[1600] (24 rounds) applied twice to the all-zero state.
#[rustfmt::skip]
const KECCAK_F1600_ZERO_STATE_TWICE: [u64; 25] = [
    0x2d5c954df96ecb3c, 0x6a332cd07057b56d, 0x093d8d1270d76b6c, 0x8a20d9b25569d094, 0x4f9c4f99e5e7f156,
    0xf957b9a2da65fb38, 0x85773dae1275af0d, 0xfaf4f247c3d810f7, 0x1f1b9ee6f79a8759, 0xe4fecc0fee98b425,
    0x68ce61b6b9ce68a1, 0xdeea66c4ba8f974f, 0x33c43d836eafb1f5, 0xe00654042719dbd9, 0x7cf8a9f009831265,
    0xfd5449a6bf174743, 0x97ddad33d8994b40, 0x48ead5fc5d0be774, 0xe3b8c8ee55b7b03c, 0x91a0226e649e42e9,
    0x900e3129e7badd7b, 0x202a9ec5faa3cce8, 0x5b3402464e1c3db6, 0x609f4e62a44c1059, 0x20d06cd26a8fbf5c,
];

#[test_case([0; 25], Rounds::Full, KECCAK_F1600_ZERO_STATE; "24 rounds zero state")]
#[test_case(KECCAK_F1600_ZERO_STATE, Rounds::Full, KECCAK_F1600_ZERO_STATE_TWICE; "24 rounds chained")]
#[test_case(KECCAK_P1600_ZERO_STATE_AFTER_ROUND_11, Rounds::Turbo, KECCAK_F1600_ZERO_STATE; "12 rounds")]
fn test_keccak_p1600_xkcp(
    mut state: [u64; KECCAK_P1600_STATE_LANES],
    rounds: Rounds,
    expected: [u64; KECCAK_P1600_STATE_LANES],
) {
    keccak_p1600(&mut state, rounds);
    assert_eq!(state, expected);
}

#[test]
fn test_rounds_conversion() {
    assert_eq!(Rounds::try_from(12), Ok(Rounds::Turbo));
    assert_eq!(Rounds::try_from(24), Ok(Rounds::Full));
    assert_eq!(u64::from(Rounds::Turbo), 12);
    assert_eq!(u64::from(Rounds::Full), 24);
    for rounds in [0, 1, 11, 13, 23, 25, (1 << 32) | 12, u64::MAX] {
        assert_eq!(Rounds::try_from(rounds), Err(InvalidRounds));
    }
    assert_eq!(
        InvalidRounds.to_string(),
        "invalid Keccak-p[1600] round count, expected 12 or 24"
    );
}

/// Parses hex, ignoring whitespace, so that vectors can be pasted as printed in
/// their source documents.
fn decode_hex(s: &str) -> Vec<u8> {
    let digits: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    hex::decode(digits).unwrap()
}

/// The `ptn(n)` message pattern of RFC 9861, section 5.
fn ptn(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// A Keccak sponge with the padding of FIPS 202 and RFC 9861 (the domain byte,
/// then a final 0x80 bit in the last byte of the block), built on
/// [`keccak_p1600`].
#[allow(clippy::arithmetic_side_effects)]
fn sponge(rate: usize, rounds: Rounds, domain: u8, message: &[u8], output_len: usize) -> Vec<u8> {
    let mut bytes = [0u8; 200];
    let mut lanes = [0u64; KECCAK_P1600_STATE_LANES];
    let mut permute = |bytes: &mut [u8; 200]| {
        for (lane, chunk) in lanes.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *lane = u64::from_le_bytes(*chunk);
        }
        keccak_p1600(&mut lanes, rounds);
        for (lane, chunk) in lanes.iter().zip(bytes.as_chunks_mut::<8>().0) {
            *chunk = lane.to_le_bytes();
        }
    };

    let mut blocks = message.chunks_exact(rate);
    for block in &mut blocks {
        bytes.iter_mut().zip(block).for_each(|(s, m)| *s ^= m);
        permute(&mut bytes);
    }
    let last = blocks.remainder();
    bytes.iter_mut().zip(last).for_each(|(s, m)| *s ^= m);
    bytes[last.len()] ^= domain;
    bytes[rate - 1] ^= 0x80;
    permute(&mut bytes);

    let mut output = Vec::with_capacity(output_len);
    loop {
        let take = (output_len - output.len()).min(rate);
        output.extend_from_slice(&bytes[..take]);
        if output.len() == output_len {
            return output;
        }
        permute(&mut bytes);
    }
}

// TurboSHAKE128 and TurboSHAKE256 (12 rounds): every TurboSHAKE test vector of
// RFC 9861, section 5, as printed there. Vectors with an output length of 10032
// bytes list only the last 32 bytes.
#[test_case(SECURITY_128, Vec::new(), 0x1f, 32,
    "1E 41 5F 1C 59 83 AF F2 16 92 17 27 7D 17 BB 53\
     8C D9 45 A3 97 DD EC 54 1F 1C E4 1A F2 C1 B7 4C";
    "TurboSHAKE128(M=`00`^0, D=`1F`, 32)")]
#[test_case(SECURITY_128, Vec::new(), 0x1f, 64,
    "1E 41 5F 1C 59 83 AF F2 16 92 17 27 7D 17 BB 53\
     8C D9 45 A3 97 DD EC 54 1F 1C E4 1A F2 C1 B7 4C\
     3E 8C CA E2 A4 DA E5 6C 84 A0 4C 23 85 C0 3C 15\
     E8 19 3B DF 58 73 73 63 32 16 91 C0 54 62 C8 DF";
    "TurboSHAKE128(M=`00`^0, D=`1F`, 64)")]
#[test_case(SECURITY_128, Vec::new(), 0x1f, 10032,
    "A3 B9 B0 38 59 00 CE 76 1F 22 AE D5 48 E7 54 DA\
     10 A5 24 2D 62 E8 C6 58 E3 F3 A9 23 A7 55 56 07";
    "TurboSHAKE128(M=`00`^0, D=`1F`, 10032), last 32 bytes")]
#[test_case(SECURITY_128, ptn(17usize.pow(0)), 0x1f, 32,
    "55 CE DD 6F 60 AF 7B B2 9A 40 42 AE 83 2E F3 F5\
     8D B7 29 9F 89 3E BB 92 47 24 7D 85 69 58 DA A9";
    "TurboSHAKE128(M=ptn(17**0 bytes), D=`1F`, 32)")]
#[test_case(SECURITY_128, ptn(17usize.pow(1)), 0x1f, 32,
    "9C 97 D0 36 A3 BA C8 19 DB 70 ED E0 CA 55 4E C6\
     E4 C2 A1 A4 FF BF D9 EC 26 9C A6 A1 11 16 12 33";
    "TurboSHAKE128(M=ptn(17**1 bytes), D=`1F`, 32)")]
#[test_case(SECURITY_128, ptn(17usize.pow(2)), 0x1f, 32,
    "96 C7 7C 27 9E 01 26 F7 FC 07 C9 B0 7F 5C DA E1\
     E0 BE 60 BD BE 10 62 00 40 E7 5D 72 23 A6 24 D2";
    "TurboSHAKE128(M=ptn(17**2 bytes), D=`1F`, 32)")]
#[test_case(SECURITY_128, ptn(17usize.pow(3)), 0x1f, 32,
    "D4 97 6E B5 6B CF 11 85 20 58 2B 70 9F 73 E1 D6\
     85 3E 00 1F DA F8 0E 1B 13 E0 D0 59 9D 5F B3 72";
    "TurboSHAKE128(M=ptn(17**3 bytes), D=`1F`, 32)")]
#[test_case(SECURITY_128, ptn(17usize.pow(4)), 0x1f, 32,
    "DA 67 C7 03 9E 98 BF 53 0C F7 A3 78 30 C6 66 4E\
     14 CB AB 7F 54 0F 58 40 3B 1B 82 95 13 18 EE 5C";
    "TurboSHAKE128(M=ptn(17**4 bytes), D=`1F`, 32)")]
#[test_case(SECURITY_128, ptn(17usize.pow(5)), 0x1f, 32,
    "B9 7A 90 6F BF 83 EF 7C 81 25 17 AB F3 B2 D0 AE\
     A0 C4 F6 03 18 CE 11 CF 10 39 25 12 7F 59 EE CD";
    "TurboSHAKE128(M=ptn(17**5 bytes), D=`1F`, 32)")]
#[test_case(SECURITY_128, ptn(17usize.pow(6)), 0x1f, 32,
    "35 CD 49 4A DE DE D2 F2 52 39 AF 09 A7 B8 EF 0C\
     4D 1C A4 FE 2D 1A C3 70 FA 63 21 6F E7 B4 C2 B1";
    "TurboSHAKE128(M=ptn(17**6 bytes), D=`1F`, 32)")]
#[test_case(SECURITY_128, vec![0xff; 3], 0x01, 32,
    "BF 32 3F 94 04 94 E8 8E E1 C5 40 FE 66 0B E8 A0\
     C9 3F 43 D1 5E C0 06 99 84 62 FA 99 4E ED 5D AB";
    "TurboSHAKE128(M=`FF FF FF`, D=`01`, 32)")]
#[test_case(SECURITY_128, vec![0xff; 1], 0x06, 32,
    "8E C9 C6 64 65 ED 0D 4A 6C 35 D1 35 06 71 8D 68\
     7A 25 CB 05 C7 4C CA 1E 42 50 1A BD 83 87 4A 67";
    "TurboSHAKE128(M=`FF`, D=`06`, 32)")]
#[test_case(SECURITY_128, vec![0xff; 3], 0x07, 32,
    "B6 58 57 60 01 CA D9 B1 E5 F3 99 A9 F7 77 23 BB\
     A0 54 58 04 2D 68 20 6F 72 52 68 2D BA 36 63 ED";
    "TurboSHAKE128(M=`FF FF FF`, D=`07`, 32)")]
#[test_case(SECURITY_128, vec![0xff; 7], 0x0b, 32,
    "8D EE AA 1A EC 47 CC EE 56 9F 65 9C 21 DF A8 E1\
     12 DB 3C EE 37 B1 81 78 B2 AC D8 05 B7 99 CC 37";
    "TurboSHAKE128(M=`FF FF FF FF FF FF FF`, D=`0B`, 32)")]
#[test_case(SECURITY_128, vec![0xff; 1], 0x30, 32,
    "55 31 22 E2 13 5E 36 3C 32 92 BE D2 C6 42 1F A2\
     32 BA B0 3D AA 07 C7 D6 63 66 03 28 65 06 32 5B";
    "TurboSHAKE128(M=`FF`, D=`30`, 32)")]
#[test_case(SECURITY_128, vec![0xff; 3], 0x7f, 32,
    "16 27 4C C6 56 D4 4C EF D4 22 39 5D 0F 90 53 BD\
     A6 D2 8E 12 2A BA 15 C7 65 E5 AD 0E 6E AF 26 F9";
    "TurboSHAKE128(M=`FF FF FF`, D=`7F`, 32)")]
#[test_case(SECURITY_256, Vec::new(), 0x1f, 64,
    "36 7A 32 9D AF EA 87 1C 78 02 EC 67 F9 05 AE 13\
     C5 76 95 DC 2C 66 63 C6 10 35 F5 9A 18 F8 E7 DB\
     11 ED C0 E1 2E 91 EA 60 EB 6B 32 DF 06 DD 7F 00\
     2F BA FA BB 6E 13 EC 1C C2 0D 99 55 47 60 0D B0";
    "TurboSHAKE256(M=`00`^0, D=`1F`, 64)")]
#[test_case(SECURITY_256, Vec::new(), 0x1f, 10032,
    "AB EF A1 16 30 C6 61 26 92 49 74 26 85 EC 08 2F\
     20 72 65 DC CF 2F 43 53 4E 9C 61 BA 0C 9D 1D 75";
    "TurboSHAKE256(M=`00`^0, D=`1F`, 10032), last 32 bytes")]
#[test_case(SECURITY_256, ptn(17usize.pow(0)), 0x1f, 64,
    "3E 17 12 F9 28 F8 EA F1 05 46 32 B2 AA 0A 24 6E\
     D8 B0 C3 78 72 8F 60 BC 97 04 10 15 5C 28 82 0E\
     90 CC 90 D8 A3 00 6A A2 37 2C 5C 5E A1 76 B0 68\
     2B F2 2B AE 74 67 AC 94 F7 4D 43 D3 9B 04 82 E2";
    "TurboSHAKE256(M=ptn(17**0 bytes), D=`1F`, 64)")]
#[test_case(SECURITY_256, ptn(17usize.pow(1)), 0x1f, 64,
    "B3 BA B0 30 0E 6A 19 1F BE 61 37 93 98 35 92 35\
     78 79 4E A5 48 43 F5 01 10 90 FA 2F 37 80 A9 E5\
     CB 22 C5 9D 78 B4 0A 0F BF F9 E6 72 C0 FB E0 97\
     0B D2 C8 45 09 1C 60 44 D6 87 05 4D A5 D8 E9 C7";
    "TurboSHAKE256(M=ptn(17**1 bytes), D=`1F`, 64)")]
#[test_case(SECURITY_256, ptn(17usize.pow(2)), 0x1f, 64,
    "66 B8 10 DB 8E 90 78 04 24 C0 84 73 72 FD C9 57\
     10 88 2F DE 31 C6 DF 75 BE B9 D4 CD 93 05 CF CA\
     E3 5E 7B 83 E8 B7 E6 EB 4B 78 60 58 80 11 63 16\
     FE 2C 07 8A 09 B9 4A D7 B8 21 3C 0A 73 8B 65 C0";
    "TurboSHAKE256(M=ptn(17**2 bytes), D=`1F`, 64)")]
#[test_case(SECURITY_256, ptn(17usize.pow(3)), 0x1f, 64,
    "C7 4E BC 91 9A 5B 3B 0D D1 22 81 85 BA 02 D2 9E\
     F4 42 D6 9D 3D 42 76 A9 3E FE 0B F9 A1 6A 7D C0\
     CD 4E AB AD AB 8C D7 A5 ED D9 66 95 F5 D3 60 AB\
     E0 9E 2C 65 11 A3 EC 39 7D A3 B7 6B 9E 16 74 FB";
    "TurboSHAKE256(M=ptn(17**3 bytes), D=`1F`, 64)")]
#[test_case(SECURITY_256, ptn(17usize.pow(4)), 0x1f, 64,
    "02 CC 3A 88 97 E6 F4 F6 CC B6 FD 46 63 1B 1F 52\
     07 B6 6C 6D E9 C7 B5 5B 2D 1A 23 13 4A 17 0A FD\
     AC 23 4E AB A9 A7 7C FF 88 C1 F0 20 B7 37 24 61\
     8C 56 87 B3 62 C4 30 B2 48 CD 38 64 7F 84 8A 1D";
    "TurboSHAKE256(M=ptn(17**4 bytes), D=`1F`, 64)")]
#[test_case(SECURITY_256, ptn(17usize.pow(5)), 0x1f, 64,
    "AD D5 3B 06 54 3E 58 4B 58 23 F6 26 99 6A EE 50\
     FE 45 ED 15 F2 02 43 A7 16 54 85 AC B4 AA 76 B4\
     FF DA 75 CE DF 6D 8C DC 95 C3 32 BD 56 F4 B9 86\
     B5 8B B1 7D 17 78 BF C1 B1 A9 75 45 CD F4 EC 9F";
    "TurboSHAKE256(M=ptn(17**5 bytes), D=`1F`, 64)")]
#[test_case(SECURITY_256, ptn(17usize.pow(6)), 0x1f, 64,
    "9E 11 BC 59 C2 4E 73 99 3C 14 84 EC 66 35 8E F7\
     1D B7 4A EF D8 4E 12 3F 78 00 BA 9C 48 53 E0 2C\
     FE 70 1D 9E 6B B7 65 A3 04 F0 DC 34 A4 EE 3B A8\
     2C 41 0F 0D A7 0E 86 BF BD 90 EA 87 7C 2D 61 04";
    "TurboSHAKE256(M=ptn(17**6 bytes), D=`1F`, 64)")]
#[test_case(SECURITY_256, vec![0xff; 3], 0x01, 64,
    "D2 1C 6F BB F5 87 FA 22 82 F2 9A EA 62 01 75 FB\
     02 57 41 3A F7 8A 0B 1B 2A 87 41 9C E0 31 D9 33\
     AE 7A 4D 38 33 27 A8 A1 76 41 A3 4F 8A 1D 10 03\
     AD 7D A6 B7 2D BA 84 BB 62 FE F2 8F 62 F1 24 24";
    "TurboSHAKE256(M=`FF FF FF`, D=`01`, 64)")]
#[test_case(SECURITY_256, vec![0xff; 1], 0x06, 64,
    "73 8D 7B 4E 37 D1 8B 7F 22 AD 1B 53 13 E3 57 E3\
     DD 7D 07 05 6A 26 A3 03 C4 33 FA 35 33 45 52 80\
     F4 F5 A7 D4 F7 00 EF B4 37 FE 6D 28 14 05 E0 7B\
     E3 2A 0A 97 2E 22 E6 3A DC 1B 09 0D AE FE 00 4B";
    "TurboSHAKE256(M=`FF`, D=`06`, 64)")]
#[test_case(SECURITY_256, vec![0xff; 3], 0x07, 64,
    "18 B3 B5 B7 06 1C 2E 67 C1 75 3A 00 E6 AD 7E D7\
     BA 1C 90 6C F9 3E FB 70 92 EA F2 7F BE EB B7 55\
     AE 6E 29 24 93 C1 10 E4 8D 26 00 28 49 2B 8E 09\
     B5 50 06 12 B8 F2 57 89 85 DE D5 35 7D 00 EC 67";
    "TurboSHAKE256(M=`FF FF FF`, D=`07`, 64)")]
#[test_case(SECURITY_256, vec![0xff; 7], 0x0b, 64,
    "BB 36 76 49 51 EC 97 E9 D8 5F 7E E9 A6 7A 77 18\
     FC 00 5C F4 25 56 BE 79 CE 12 C0 BD E5 0E 57 36\
     D6 63 2B 0D 0D FB 20 2D 1B BB 8F FE 3D D7 4C B0\
     08 34 FA 75 6C B0 34 71 BA B1 3A 1E 2C 16 B3 C0";
    "TurboSHAKE256(M=`FF FF FF FF FF FF FF`, D=`0B`, 64)")]
#[test_case(SECURITY_256, vec![0xff; 1], 0x30, 64,
    "F3 FE 12 87 3D 34 BC BB 2E 60 87 79 D6 B7 0E 7F\
     86 BE C7 E9 0B F1 13 CB D4 FD D0 C4 E2 F4 62 5E\
     14 8D D7 EE 1A 52 77 6C F7 7F 24 05 14 D9 CC FC\
     3B 5D DA B8 EE 25 5E 39 EE 38 90 72 96 2C 11 1A";
    "TurboSHAKE256(M=`FF`, D=`30`, 64)")]
#[test_case(SECURITY_256, vec![0xff; 3], 0x7f, 64,
    "AB E5 69 C1 F7 7E C3 40 F0 27 05 E7 D3 7C 9A B7\
     E1 55 51 6E 4A 6A 15 00 21 D7 0B 6F AC 0B B4 0C\
     06 9F 9A 98 28 A0 D5 75 CD 99 F9 BA E4 35 AB 1A\
     CF 7E D9 11 0B A9 7C E0 38 8D 07 4B AC 76 87 76";
    "TurboSHAKE256(M=`FF FF FF`, D=`7F`, 64)")]
fn test_turboshake_rfc9861(
    rate: usize,
    message: Vec<u8>,
    domain: u8,
    output_len: usize,
    expected_tail: &str,
) {
    let expected_tail = decode_hex(expected_tail);
    let output = sponge(rate, Rounds::Turbo, domain, &message, output_len);
    assert!(output.ends_with(&expected_tail));
}

// SHAKE128 and SHAKE256 (24 rounds): NIST CAVP byte-oriented SHAKE test vectors
// (SHAKE{128,256}{ShortMsg,LongMsg,VariableOut}.rsp in
// shakebytetestvectors.zip). The ShortMsg lengths are those around the rate
// (empty, one byte, rate - 1, rate, rate + 1, two blocks), the first LongMsg
// vector, and the VariableOut lengths at the bounds and, for SHAKE256, around
// the rate.
#[test_case(SECURITY_128,
    "",
    "7f9c2ba4e88f827d616045507605853e";
    "SHAKE128ShortMsg Len = 0")]
#[test_case(SECURITY_128,
    "0e",
    "fa996dafaa208d72287c23bc4ed4bfd5";
    "SHAKE128ShortMsg Len = 8")]
#[test_case(SECURITY_128,
    "18636f702f216b1b9302e59d82192f4e002f82d526c3f04cbd4f9b9f0bcd2535\
     ed7a67d326da66bdf7fc821ef0fff1a905d56c81e4472856863908d104301133\
     ad111e39552cd542ef78d9b35f20419b893f4a93aee848e9f86ae3fd53d27fea\
     7fb1fc69631fa0f3a5ff51267785086ab4f682d42baf394b3b6992e9a0bb58a3\
     8ce0692df9bbaf183e18523ee1352c5fad817e0c04a3e1c476be7f5e92f482a6\
     fb29cd4bbf09ea",
    "b7b9db481898f888e5ee4ed629859844";
    "SHAKE128ShortMsg Len = 1336")]
#[test_case(SECURITY_128,
    "5d9ff9fe63c328ddbe0c865ac6ba605c52a14ee8e4870ba320ce849283532f25\
     51959e74cf1a54c8b30ed75dd92e076637e4ad5213b3574e73d6640bd6245bc1\
     21378174dccdaa769e6e4f2dc650e1166c775d0a982021c0b160fe9438098e86\
     b6cdc786f2a6d1ef68751551f7e99773daa28598d9961002c0b47ab511c8707d\
     f69f9b32796b723bf7685251d2c0d08567ad4e8540ddcc1b8a1a01f6c92aaaad\
     caf42301d9e53463",
    "f50af2684408915871948779a14c147c";
    "SHAKE128ShortMsg Len = 1344")]
#[test_case(SECURITY_128,
    "38c0be76e7b60f262f1499e328e0519f864bbb9d134d00345d8942d0ab762c39\
     36c0cd1896eca6b77b3c01089dd285e9f61708a62e5ea4bf57c50decda5c215f\
     b18ac149d7ace09ffdfed91e7fbf068d96908e42cf1e7ee7bc001c7ee9e378a3\
     11e44311923de4681f24c92eb5f0fb13d07ef679ded3b733f402168dc050568d\
     bf97fb79afe8db994874783e27ad8d040ba8e75343c6762c6793a42247eee5a6\
     216b908817f5edbbdf",
    "e4786ad8f2ea9c8e420a6f50b5feec9a";
    "SHAKE128ShortMsg Len = 1352")]
#[test_case(SECURITY_128,
    "5d8f84b2f208b58a68e88ce8efb543a8404f0ec0c9805c760ad359d13faab84d\
     3f8bb1d2a4bb45e72c0ec9245ffda2e572f94e466cffa44b876d5c5ed914d1ff\
     338e06b74ad1e74d1405d23d759356661b7f3b03a7f7c2dc0d2c2dbe3d608228\
     03408d472b752424ea76af1d79a0e7920388dde0c1903e9364b8d6d7b3b75430\
     754b4d6b91cd83d5740866aab34bdbd0f1bd3dc504f1a1d753ba5f938241ce7f\
     52544e0cc2018cc67b6401ce6abdbc8aafc5629bb643730fa3daced8f425787d\
     61069910073ac760c631876fe81d1127034a544820ad3aa51cbf2d904f8cda93\
     6c063561a8a0bd0b1f1801777394630fb6f11cb68a588000861283a2dc9d7d27\
     39ff2ae5ed5af5304cc176cd544a39a99064c1cb3b6bcc88a97ad9f6e381e8a3\
     929781861e91f73516d3ee59d3661b5f584b4b717d0fa7a54da03674ac5fa36d\
     3d76412a826c4c8445f7720337119198",
    "b4813895ae01b43c9d9ed85a8b03aaf4";
    "SHAKE128ShortMsg Len = 2688")]
#[test_case(SECURITY_128,
    "a6fe00064257aa318b621c5eb311d32bb8004c2fa1a969d205d71762cc5d2e63\
     3907992629d1b69d9557ff6d5e8deb454ab00f6e497c89a4fea09e257a6fa207\
     4bd818ceb5981b3e3faefd6e720f2d1edd9c5e4a5c51e5009abf636ed5bca53f\
     e159c8287014a1bd904f5c8a7501625f79ac81eb618f478ce21cae6664acffb3\
     0572f059e1ad0fc2912264e8f1ca52af26c8bf78e09d75f3dd9fc734afa8770a\
     be0bd78c90cc2ff448105fb16dd2c5b7edd8611a62e537db9331f5023e16d6ec\
     150cc6e706d7c7fcbfff930c7281831fd5c4aff86ece57ed0db882f59a5fe403\
     105d0592ca38a081fed84922873f538ee774f13b8cc09bd0521db4374aec69f4\
     bae6dcb66455822c0b84c91a3474ffac2ad06f0a4423cd2c6a49d4f0d6242d6a\
     1890937b5d9835a5f0ea5b1d01884d22a6c1718e1f60b3ab5e232947c76ef70b\
     344171083c688093b5f1475377e3069863",
    "3109d9472ca436e805c6b3db2251a9bc";
    "SHAKE128LongMsg Len = 2696")]
#[test_case(SECURITY_128,
    "84e950051876050dc851fbd99e6247b8",
    "8599bd89f63a848c49ca593ec37a12c6";
    "SHAKE128VariableOut Outputlen = 128")]
#[test_case(SECURITY_128,
    "a8ded9816defca8327c194a48a88ae4e",
    "ed7397b2215c6c412bf444b1b96fc55c531aef025c6dd13fb4ab53fcc20c9191\
     7d82c8d6710a8d7b4c24d18b54150490e98ee01b4a4b9790d1878810a8392d3f\
     a203b066327c0c67cace3a08c57d0d30b62ba43121d8d715637884f055c55ad6\
     689692249885dce01c96979f1a2b309943e14abb0ba8e227bceb381667579e10\
     694bd442b99064aa88501431";
    "SHAKE128VariableOut Outputlen = 1120")]
#[test_case(SECURITY_256,
    "",
    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f";
    "SHAKE256ShortMsg Len = 0")]
#[test_case(SECURITY_256,
    "0f",
    "aabb07488ff9edd05d6a603b7791b60a16d45093608f1badc0c9cc9a9154f215";
    "SHAKE256ShortMsg Len = 8")]
#[test_case(SECURITY_256,
    "362f1eb00b37a9613b1ae82b90452579d42f8b1f9ede95f86badc6cdf04c9b79\
     af08be4bc94d7cac136979026b92a2d44d2b642ea1431b47d75fce61367919f1\
     71486a007cc271d19de0d1c4c6a11c7a2251fe3aee0bb8938a7dd043d0eb0758\
     a4768c95cc9f6f1703075839487879b47c29c10b2c3e5326ac8f363c65aa4ef7\
     6f1b8bd363eb60",
    "c6ce60c1852ea780ed845aac4ca6a30e09f5c0064c9675865178717cfeb1dc97";
    "SHAKE256ShortMsg Len = 1080")]
#[test_case(SECURITY_256,
    "d8f12b97f81d47aebbfb7314ff04172cf2be71c3778e238bcccdeecb691fbd54\
     2b00e5b7b1a0abb507f107f781fea700ea7e375fdea9e029754a0ea62216774b\
     da3c59e8783d022360fe9625621c0d93e27f7bc03632942150716f019d048a75\
     2ccc0f93139c55df0f4aaa066a0550cf22e8c54e47d0475ba56b9842a392ffbc\
     6bd98f1e4b64abd1",
    "e2e1c432dd07c2ee89a78f31211c92eeb5306c4fa4db93c4e5cd43080d6079e4";
    "SHAKE256ShortMsg Len = 1088")]
#[test_case(SECURITY_256,
    "a10d05d7e51e75dc150f640ec4722837220b86df2a3580ca1c826ec22ea25097\
     7e8663634cc4f212663e6f22e3ffc2a81465e194b885a1356fcbcc0072e1738d\
     80d285e21c70a1f4f5f3296ba6e298a69f3715ff63be4850f5be6cb68cdba594\
     8e3b94dbbce82989aa75b97073e55139aac849a894a71c2294a2776ce6588fb5\
     9007b8d796f434da6e",
    "02f17bf86dc7b7f9c3fb96e4b3a10ca574cd0f8dedda50f3dda8008ce9e8fec9";
    "SHAKE256ShortMsg Len = 1096")]
#[test_case(SECURITY_256,
    "104fefe89f08d15d36a2233f42a7defa917c5ad2642e06cac56d5cc51ad914ec\
     fb7d984f4199b9cf5fa5a03bf69207b9a353a9681c9cf6437bea0c49d9c3e3db\
     1f3fc76519c70c40cc1dfdd70a9c150943c272cf9eeb861f485f10100c8f4a3e\
     259c6470501932782512225ba64d70b219cf9d5013a21d25d6d65062dcc6b3de\
     b49d58b90d18933f118df70ff42c807ccc851233a34a221eca56b38971ef8584\
     75488988794a975d3894633a19c1ae2f05e9b9c0756affd3cfe823ccf29228f6\
     0fa7e025bc39a79943325126409460926b057a3fb28a1b098b938872883804fd\
     2bc245d7fd6d29bcda6ca6198f2eff6ea7e03ef78133de8ba65fc8c45a688160\
     719fa1e7646d878ea44c4b5c2e16f48b",
    "46293a63c235750d58a24edca5ba637b96cae74325c6c8122c4155c0d15805e6";
    "SHAKE256ShortMsg Len = 2176")]
#[test_case(SECURITY_256,
    "dc5a100fa16df1583c79722a0d72833d3bf22c109b8889dbd35213c6bfce2058\
     13edae3242695cfd9f59b9a1c203c1b72ef1a5423147cb990b5316a852666758\
     94e2644c3f9578cebe451a09e58c53788fe77a9e850943f8a275f830354b0593\
     a762bac55e984db3e0661eca3cb83f67a6fb348e6177f7dee2df40c4322602f0\
     94953905681be3954fe44c4c902c8f6bba565a788b38f13411ba76ce0f9f6756\
     a2a2687424c5435a51e62df7a8934b6e141f74c6ccf539e3782d22b5955d3baf\
     1ab2cf7b5c3f74ec2f9447344e937957fd7f0bdfec56d5d25f61cde18c0986e2\
     44ecf780d6307e313117256948d4230ebb9ea62bb302cfe80d7dfebabc4a51d7\
     687967ed5b416a139e974c005fff507a96",
    "2bac5716803a9cda8f9e84365ab0a681327b5ba34fdedfb1c12e6e807f45284b";
    "SHAKE256LongMsg Len = 2184")]
#[test_case(SECURITY_256,
    "c61a9188812ae73994bc0d6d4021e31bf124dc72669749111232da7ac29e61c4",
    "23ce";
    "SHAKE256VariableOut Outputlen = 16")]
#[test_case(SECURITY_256,
    "dc886df3f69c49513de3627e9481db5871e8ee88eb9f99611541930a8bc885e0",
    "00648afbc5e651649db1fd82936b00dbbc122fb4c877860d385c4950d56de7e0\
     96d613d7a3f27ed8f26334b0ccc1407b41dccb23dfaa529818d1125cd5348092\
     524366b85fabb97c6cd1e6066f459bcc566da87ec9b7ba36792d118ac39a4cce\
     f6192bbf3a54af18e57b0c146101f6aeaa822bc4b4c9708b09f0b3bab41bcce9\
     64d999d1107bd7c2";
    "SHAKE256VariableOut Outputlen = 1088")]
#[test_case(SECURITY_256,
    "8d8001e2c096f1b88e7c9224a086efd4797fbf74a8033a2d422a2b6b8f6747e4",
    "2e975f6a8a14f0704d51b13667d8195c219f71e6345696c49fa4b9d08e9225d3\
     d39393425152c97e71dd24601c11abcfa0f12f53c680bd3ae757b8134a9c10d4\
     29615869217fdd5885c4db174985703a6d6de94a667eac3023443a8337ae1bc6\
     01b76d7d38ec3c34463105f0d3949d78e562a039e4469548b609395de5a4fd43\
     c46ca9fd6ee29ada5e";
    "SHAKE256VariableOut Outputlen = 1096")]
#[test_case(SECURITY_256,
    "dc886df3f69c49513de3627e9481db5871e8ee88eb9f99611541930a8bc885e0",
    "00648afbc5e651649db1fd82936b00dbbc122fb4c877860d385c4950d56de7e0\
     96d613d7a3f27ed8f26334b0ccc1407b41dccb23dfaa529818d1125cd5348092\
     524366b85fabb97c6cd1e6066f459bcc566da87ec9b7ba36792d118ac39a4cce\
     f6192bbf3a54af18e57b0c146101f6aeaa822bc4b4c9708b09f0b3bab41bcce9\
     64d999d1107bd7c27af989ebe1e104a35478df362ec4c9628f5ea29cc1164b92\
     960d42068a59b1ddcb8875722ed59df36ea654d97b6bf39e5075121ec93f8a8e\
     a6ee5d923997ae8a9d4c315a3d074e3ff83dfa26490f0f5b00a3cc3f110f0f76\
     1eaac885a3d1eee302014191733bf77b4d58cca49258897d6460";
    "SHAKE256VariableOut Outputlen = 2000")]
fn test_shake_nist_cavp(rate: usize, message: &str, output: &str) {
    let output = decode_hex(output);
    assert_eq!(
        sponge(rate, Rounds::Full, 0x1f, &decode_hex(message), output.len()),
        output
    );
}

// The NIST CAVP SHAKE Monte Carlo test (SHA3VS, SHAKE{128,256}Monte.rsp), first
// checkpoint: 1000 chained SHAKE invocations with pseudorandom output lengths.
#[test_case(SECURITY_128, 16, 140, "c8b310cb97efa3855434998fa81c7674", &[
        "fe8c476993b47b10c98303a04c6212dfb341426d748d3926140aee0a151fc80f\
         a1",
    ]; "SHAKE128Monte")]
#[test_case(SECURITY_256, 2, 250, "48a0321b3653e4e86446d00f6a036efd", &[
        "5410fae0cd08b96ac832890a2f4caa8b3d404e9f71e5ced4f3ef34f15c5aeb7b\
         4c69ab3526dbe59118d5db5eb90f11a0e7f0aa5e10f648dace0e043732f6e948\
         c8cf02af090107e3f9e8e07be835d0cdce6343248df67c669a36c6d3d0dcbbbb\
         7b135e1751f0ed01f275840e0c20309d77ac802bbb0bf991373e7560ceb7d332\
         bfad7ae827c97233fb79b66f01619759e2c7dab42a2ef3dfdda8a18fe4a4047d\
         e51279f513b318e7765b52f71575df51e6720936f68d9e4cd8342a8aafdd82d4\
         7a2f08de05956a5d97c6e72d2c77b74f5a3cc6d68c3549206c8485fc87b408e1\
         9ebbb7f9c0027a492120bc",
    ]; "SHAKE256Monte")]
#[allow(clippy::arithmetic_side_effects)]
fn test_shake_nist_cavp_monte(
    rate: usize,
    min_output_len: usize,
    max_output_len: usize,
    seed: &str,
    checkpoints: &[&str],
) {
    let mut message = decode_hex(seed);
    let mut output_len = max_output_len;
    for checkpoint in checkpoints {
        for _ in 0..1000 {
            message.resize(16, 0);
            message = sponge(rate, Rounds::Full, 0x1f, &message, output_len);
            let rightmost = u16::from_be_bytes(message[message.len() - 2..].try_into().unwrap());
            output_len =
                min_output_len + usize::from(rightmost) % (max_output_len - min_output_len + 1);
        }
        assert_eq!(message, decode_hex(checkpoint));
    }
}
