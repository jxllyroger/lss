rule Suspicious_Encoded_Shell_Dropper {
    meta:
        description = "Detects obfuscated base64/hex shell pipe-to-interpreter droppers"
    strings:
        $b64_sh = /echo\s+['"]?[A-Za-z0-9+\/=]{40,}['"]?\s*\|\s*base64\s+-d\s*\|\s*(ba)?sh/
        $curl_sh = /(curl|wget)\s+[^\n|]+\|\s*(sudo\s+)?(ba)?sh/
        $dev_tcp = "/dev/tcp/"
    condition:
        any of them
}

rule Suspicious_PHP_Webshell_Obfuscation {
    meta:
        description = "Detects classic obfuscated PHP execution chains"
    strings:
        $php = "<?php" nocase
        $eval_b64 = /eval\s*\(\s*(gzinflate|base64_decode|str_rot13|gzuncompress)\s*\(/ nocase
        $shell_req = /(system|passthru|shell_exec|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
    condition:
        $php and any of ($eval_b64, $shell_req)
}

rule UPX_Packed_ELF_Binary {
    meta:
        description = "Flags UPX-packed Linux ELF executables for manual inspection"
    strings:
        $elf = { 7F 45 4C 46 }
        $upx = "UPX!"
    condition:
        $elf at 0 and $upx
}

rule EICAR_Test_File {
    meta:
        description = "Standard EICAR antivirus test signature"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0
}

rule EICAR_Test_File {
    meta:
        description = "Standard EICAR antivirus test signature"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0
}
