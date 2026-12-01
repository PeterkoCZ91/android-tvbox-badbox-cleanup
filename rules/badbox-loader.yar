/*
  BADBOX loader in libandroid_runtime.so (Box B / A95X F3 Air II, S905W2, Android 11, armv7)

  Static analysis only; nothing was executed. Verified against the original library
  (sha256 bb52d227...6e21), the repaired lar.so (b452176e...d83d) and the other ELF
  files from the firmware (no false positives).
  Rules are YARA 4.x compatible (tested with yara-x).
*/

import "elf"

private rule elf_arm32 {
    condition:
        uint32(0) == 0x464c457f and uint8(4) == 1 and uint16(18) == 40
}

/* 1) Encrypted loader body: the dexData array (169,364 bytes), "dex\n035\0" XORed with 0x2f.
      Independent of the injection; it also hits the repaired library (the payload is still
      there, it is just never called). */
rule BADBOX_libandroid_runtime_dexData_payload
{
    meta:
        description = "libandroid_runtime.so carries the XOR-0x2f encrypted BADBOX loader DEX (symbol dexData)"
        sample_sha256 = "bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21"
    strings:
        $dex_xor2f   = { 4B 4A 57 25 1F 1C 1A 2F }              // "dex\n035\0" ^ 0x2f
        $sym_dexdata = "dexData" fullword
        $sym_cute    = "_Z8CutecodePcPi"                        // string decoder (key 1,2,3,4,5)
        $sym_logread = "__android_log_buf_read" fullword        // masquerade: liblog does not export this function
        $key5        = { 01 00 00 00 02 00 00 00 03 00 00 00 04 00 00 00 05 00 00 00 }
        // encrypted (key 01 02 03 04 05) class names inside the dex: com.jar.coreloader.CoreClassLoader, com.jar.api.Native, com.jar.app.Main
        $c_core      = "bmn*o`p-gjsgokdegq*FnpfGi`qpHj`ffv"
        $c_native    = "bmn*o`p-euh,Meqhtf"
        $c_main      = "bmn*o`p-euq,Nelo"
    condition:
        elf_arm32 and $dex_xor2f and $sym_dexdata and 2 of ($sym_cute, $sym_logread, $key5, $c_core, $c_native, $c_main)
}

/* 2) ACTIVE injection in println_native: a blx to the masqueraded __android_log_buf_read
      (original bytes 9f f0 9c ec @0x67e24). Stock println_native has nothing there
      (82 46 30 46 ...).
      BUILD-SPECIFIC CAVEAT: the register allocation matched here is specific to this
      build; a rebuilt or differently compiled library may not match. Rule 1 does not
      depend on registers. */
rule BADBOX_println_native_injected_call
{
    meta:
        description = "println_native with an inserted BLX before __android_log_buf_write (active loader)"
        file_offset = "0x67e24"
    strings:
        //            mov sl,r0 | mov r0,r4 | BLX imm (hw1 F0..F7) | mov r0,r6 ; mov r1,r7 ; mov r2,r5 ; mov r3,sl
        $inj = { 82 46 20 46 ?? (F0|F1|F2|F3|F4|F5|F6|F7) ?? (E8|E9|EA|EB|EC|ED|EE|EF|C8|C9|CA|CB|CC|CD|CE|CF|F8|F9|FA|FB|FC|FD|FE|FF|D8|D9|DA|DB|DC|DD|DE|DF) 30 46 39 46 2A 46 53 46 }
    condition:
        elf_arm32 and $inj
}

/* 3) Repaired (neutralized) variant: same context, but 2x Thumb NOP instead of the BLX.
      Acts as a check that the repair is in place (should match the repaired lar.so,
      not the original). */
rule BADBOX_println_native_NEUTRALIZED
{
    meta:
        description = "println_native where the injected call was overwritten with 00bf00bf (the repaired lar.so)"
        sample_sha256 = "b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d"
    strings:
        $nop = { 82 46 20 46 00 BF 00 BF 30 46 39 46 2A 46 53 46 }
    condition:
        elf_arm32 and $nop
}
