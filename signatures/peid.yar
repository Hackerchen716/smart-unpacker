/*
 * SmartUnpacker - PEiD 风格 YARA 签名库
 * 覆盖主流压缩壳和保护壳
 */

rule UPX_compressed {
    meta:
        packer = "UPX"
        confidence = 95
    strings:
        $s1 = "UPX0" ascii
        $s2 = "UPX1" ascii
        $s3 = "UPX!" ascii
        $s4 = { 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 83 CD FF }
        $s5 = { 60 89 E5 31 D2 64 8B 52 30 }
    condition:
        uint16(0) == 0x5A4D and (2 of ($s1, $s2, $s3) or $s4 or $s5)
}

rule UPX_v3x {
    meta:
        packer = "UPX"
        version = "3.x"
        confidence = 98
    strings:
        $a = { 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 EB 10 }
        $b = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and $a and $b
}

rule ASPack_v2x {
    meta:
        packer = "ASPack"
        confidence = 90
    strings:
        $s1 = ".aspack" ascii
        $s2 = ".adata"  ascii
        $ep = { 60 E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and ($s1 or $s2 or $ep)
}

rule ASPack_v212 {
    meta:
        packer = "ASPack"
        version = "2.12"
        confidence = 95
    strings:
        $a = { 60 E8 00 00 00 00 58 20 C0 79 }
    condition:
        uint16(0) == 0x5A4D and $a
}

rule FSG_v10 {
    meta:
        packer = "FSG"
        version = "1.0"
        confidence = 92
    strings:
        $a = { BE ?? ?? ?? ?? BF ?? ?? ?? ?? FC B2 80 }
    condition:
        uint16(0) == 0x5A4D and $a
}

rule FSG_v20 {
    meta:
        packer = "FSG"
        version = "2.0"
        confidence = 92
    strings:
        $a = { 87 25 ?? ?? ?? ?? 61 94 55 A4 B6 80 }
    condition:
        uint16(0) == 0x5A4D and $a
}

rule MPRESS_v1x {
    meta:
        packer = "MPRESS"
        confidence = 88
    strings:
        $s1 = ".MPRESS1" ascii
        $s2 = ".MPRESS2" ascii
    condition:
        uint16(0) == 0x5A4D and ($s1 or $s2)
}

rule PEtite_v2x {
    meta:
        packer = "PEtite"
        confidence = 88
    strings:
        $s1 = ".petite" ascii
        $ep = { B8 ?? ?? ?? ?? 6A 00 39 05 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and ($s1 or $ep)
}

rule NsPack_v3x {
    meta:
        packer = "NsPack"
        confidence = 90
    strings:
        $s1 = "nsp0" ascii
        $s2 = "nsp1" ascii
        $ep = { 9C 60 E8 00 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and (($s1 and $s2) or $ep)
}

rule MEW_v11 {
    meta:
        packer = "MEW"
        version = "11"
        confidence = 85
    strings:
        $b = "MEW" ascii
    condition:
        uint16(0) == 0x5A4D and $b
}

rule PECompact_v2x {
    meta:
        packer = "PECompact"
        confidence = 85
    strings:
        $s1 = "PEC2" ascii
        $ep = { EB 06 68 ?? ?? ?? ?? C3 9C 60 E8 }
    condition:
        uint16(0) == 0x5A4D and ($s1 or $ep)
}

rule Themida_v2x {
    meta:
        packer = "Themida"
        confidence = 80
    strings:
        $s1 = ".themida" ascii nocase
        $s2 = ".winlicense" ascii nocase
        $s3 = "Themida" ascii
        $s4 = "WinLicense" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule VMProtect_v2x {
    meta:
        packer = "VMProtect"
        confidence = 80
    strings:
        $s1 = ".vmp0" ascii
        $s2 = ".vmp1" ascii
        $s3 = "VMProtect" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Obsidium_v1x {
    meta:
        packer = "Obsidium"
        confidence = 82
    strings:
        $s1 = ".obsidium" ascii
        $ep = { EB 02 ?? ?? E8 26 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and ($s1 or $ep)
}

rule Armadillo_v9x {
    meta:
        packer = "Armadillo"
        confidence = 78
    strings:
        $s1 = "Silicon Realms" ascii
        $s2 = "Armadillo" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule ExeStealth_v2x {
    meta:
        packer = "ExeStealth"
        confidence = 80
    strings:
        $s1 = ".exestealth" ascii nocase
        $s2 = "ExeStealth" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule ConfuserEx_dotnet {
    meta:
        packer = "ConfuserEx"
        confidence = 85
    strings:
        $s1 = "ConfuserEx" ascii
        $s2 = "Confuser.Core" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule dotNET_Reactor {
    meta:
        packer = ".NET Reactor"
        confidence = 82
    strings:
        $s1 = ".NET Reactor" ascii
        $s2 = "NETReactor" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule UPX_ELF {
    meta:
        packer = "UPX"
        confidence = 97
    strings:
        $s1 = "UPX!" ascii
        $s2 = "$Info: This file is packed with the UPX" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}
