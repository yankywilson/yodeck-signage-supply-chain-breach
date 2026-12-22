/*
  yodeck_signage_breach.yar
  Yodeck digital-signage supply chain breach (2026-12-19) - YARA detection pack
  Author : Yanky Wilson (https://github.com/yankywilson)
  Date   : 2026-12-22
  Licence: MIT (see LICENSE in the repository root)

  Built from three inputs:
    (a) delivery artifacts recovered from one affected Yodeck customer's player memory (NOVEL),
    (b) static analysis of the public "Crypto Webminer" browser-miner libraries (karma.js, perfektweb.js)
        as served on 2026-12-22. These files are NOT proven identical to what ran on the players,
    (c) Yodeck's published block list (status.yodeck.com incident 1163146, 2026-12-21).

  Rules
    1  YSB_Yodeck_PentestMiner_Widget_Delivery   widget delivery path and content IDs (player memory, logs, caches)
    2  YSB_CryptoWebminer_Loader_Library         karma.js / perfektweb.js, or a page that loads them
    3  YSB_CrySpeed_WebGPU_Miner_Core            the "CrySpeed" WebGPU SHA-256d stratum core (raw file, decoded source, memory)
    4  YSB_CryptoWebminer_Embedded_WASM          base64 slices of the two embedded WebAssembly engines (exact build)
    5  YSB_RandomX_WASM_Module_Generic           any raw RandomX WebAssembly module (generic)
    6  YSB_Yodeck_Breach_Network_IOCs            block-list domains, IPs and the attacker VPS as strings (files, logs, memory)
    7  YSB_CWM_Loader_ClearGlue_And_Globals      plain-text worker-spawn glue and un-renamed globals
    8  YSB_CWM_Worker_RandomX_WasmJIT_Glue       worker-layer export names (CRXY / LetsGo / letzfetz / _rxjit_*)
    9  YSB_CrySpeed_Core_Raw_File_Strings        CrySpeed strings as stored in the raw file (incl. \x20-escaped WGSL)
   10  YSB_CWM_Runtime_Memory_Strings            strings that exist only after decoding or at run time (JSON frames, labels)
   11  YSB_CWM_RandomX_Wasm_JIT_Module           RandomX wasm with JIT header template and nested SIMD AES helper
   12  YSB_CWM_MultiAlgo_Wasm_Module             the second wasm module (multi-algorithm CPU hasher)

  All rules are module-free (no "import" lines). uint32() is a built-in function, not a module.

  Note on rule 3 (corrected 2026-12-22): most single-token CrySpeed strings (__CryMinerScriptLoaded,
  lh_engine_pref, luckyhash01, mining.*) ARE visible in the raw library files, because that layer's
  string array is plain, not encoded. Strings that contain spaces are stored with \x20 escapes in the
  raw file and only match in decoded source or memory; rule 9 covers the escaped forms.

  False positives: rules 6 and 10 also match documents that only LIST the indicators or parameters
  (this file, threat reports, cached copies of the vendor status page, the mining service's own
  integration page). Rules 2, 5 and 6 also fire on unrelated cryptojacking that uses the same public
  mining service; that is intended, but it is not proof of this breach.
*/

rule YSB_Yodeck_PentestMiner_Widget_Delivery
{
    meta:
        description = "Yodeck breach 2026-12-19: malicious widget delivery path and content IDs seen in player memory"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high"
        source = "NOVEL - recovered from one affected Yodeck customer's player memory"
    strings:
        $path  = "widgets/pentestminer/" ascii wide nocase
        $w1    = "widget_888888881" ascii wide
        $w2    = "widget_888888882" ascii wide
        $pl    = "playlist_888888882" ascii wide
        $sh    = "show_888888882" ascii wide
    condition:
        $path or 2 of ($w1, $w2, $pl, $sh)
}

rule YSB_CryptoWebminer_Loader_Library
{
    meta:
        description = "Crypto Webminer browser miner library (karma.js / perfektweb.js) or a page that loads it"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high"
        source = "Libraries retrieved 2026-12-22 from thelifewillbefine[.]de and ethereum-pocket[.]com (both on Yodeck's block list)"
        sha256_karma_as_recovered = "b2f43b3ff9322af4fa92ba52fa3891334e5ee090fe131956236703f1639f7398"
        sha256_perfektweb_as_recovered = "69287c131ea34fe9b5c7049f6a9656734e4b837c1359efe3d57b672e53407b79"
    strings:
        $f1 = "EverythingIsLife" ascii wide
        $f2 = "LifeIsEverything" ascii wide
        $f3 = "PerfektStart" ascii wide
        $f4 = "EverythingIsBinary" ascii wide
        $f5 = "DontBeEvil" ascii wide
        $f6 = "RisingSun" ascii wide
        $u1 = "/karma/karma.js" ascii wide nocase
        $u2 = "/perfekt/perfektweb.js" ascii wide nocase
        $p1 = "wss://lokilokione.de:10008" ascii wide nocase
        $q1 = "?nosaj=" ascii wide
        $q2 = "?jason=" ascii wide
    condition:
        $p1 or any of ($u*) or 2 of ($f*) or (1 of ($f*) and 1 of ($q*))
}

rule YSB_CrySpeed_WebGPU_Miner_Core
{
    meta:
        description = "CrySpeed WebGPU SHA-256d stratum miner core embedded in the Crypto Webminer library"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "medium-high"
        note = "Single-token strings ($a1, $a4-$a6, $s*) are visible in the raw library file. Strings with spaces ($a2, $a3, $a7, $a8) match only in decoded source or memory."
    strings:
        $a1 = "__CryMinerScriptLoaded" ascii wide
        $a2 = "CrySpeed.js did not expose window.CrySpeed" ascii wide
        $a3 = "Embedded CrySpeed was not initialized" ascii wide
        $a4 = "__lh_embed_shims" ascii wide
        $a5 = "lh_engine_pref" ascii wide
        $a6 = "luckyhash01" ascii wide
        $a7 = "Please enter the proxy WebSocket URL." ascii wide
        $a8 = "CPU fallback is disabled. WebGPU is required." ascii wide
        $s1 = "mining.notify" ascii wide
        $s2 = "mining.set_difficulty" ascii wide
        $s3 = "mining.submit" ascii wide
    condition:
        2 of ($a*) or (1 of ($a*) and 2 of ($s*))
}

rule YSB_CryptoWebminer_Embedded_WASM
{
    meta:
        description = "Base64 slices of the two WebAssembly miner engines (RandomX; multi-algorithm) embedded in karma.js / perfektweb.js"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high for these exact builds"
        wasm_randomx_sha256 = "ad72867043cd0dbf06a406687c9f7e731f22f17061774af43e88db5b31d55622"
        wasm_multialgo_sha256 = "ddec07f4051e6b74c6c7c4bfb068f30be0bb1b6e39fb3b31ca6edcbd2377c79e"
    strings:
        $rx1 = "CyAJIAdBgAFyOgAAQQEgB0EOdiIGRQ0AGiAPIAVBgAFyOgAEIAdBFXYi" ascii
        $rx2 = "DgwBCyALQv2dgeHRn9SQDzcAdSALQt2G4Onvv4CQGzcAbSALQpz6w4ri" ascii
        $cn1 = "IAh8IDAgMXwgKVatfSEuCyAFpyEVAn4gDkUEQCAoISkgKgwBCyALIC0+" ascii
        $cn2 = "DSITIAQpA4ANIhF8IBFCAYZC/v///x+DIBNC/////w+DfnwiESAEKQPg" ascii
    condition:
        any of them
}

rule YSB_RandomX_WASM_Module_Generic
{
    meta:
        description = "Raw WebAssembly module that contains the RandomX proof-of-work engine (generic browser miner)"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "medium - generic, matches any RandomX wasm build"
    strings:
        $r1 = "N7randomx15BytecodeMachineE" ascii
        $r2 = "randomx_vm" ascii
        $r3 = "N7randomx13InterpretedVm" ascii
    condition:
        uint32(0) == 0x6d736100 and 2 of them
}

rule YSB_Yodeck_Breach_Network_IOCs
{
    meta:
        description = "Yodeck breach 2026-12-19: block-list domains and IPs plus the attacker VPS as strings (attacker pwnd.click family and 130.12.181.214, mining-service hosts, DDoS-measurement hosts). Also matches documents that list them."
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high for the indicator, low for intent (see false-positive note in the header)"
        source = "PUBLISHED - status.yodeck.com incident 1163146; 130.12.181.214 NOVEL (attacker VPS from 2026-12-21/22)"
        note = "202.61.204.169 and 89.58.15.35 are infrastructure of the public mining service, not attacker C2 (moderate confidence)"
    strings:
        $c1  = "pwnd.click" ascii wide nocase
        $c2  = "202.61.204.169" ascii wide
        $c3  = "89.58.15.35" ascii wide
        $c4  = "lokilokione.de" ascii wide nocase
        $c5  = "lokilokitwo.de" ascii wide nocase
        $c6  = "lokilokithree.de" ascii wide nocase
        $c7  = "lokilokifour.de" ascii wide nocase
        $c8  = "130.12.181.214" ascii wide
        $m1  = "thelifewillbefine.de" ascii wide nocase
        $m2  = "crypto-webminer.com" ascii wide nocase
        $m3  = "easyhash.de" ascii wide nocase
        $m4  = "dontbeevils.de" ascii wide nocase
        $m5  = "donttbeevils.de" ascii wide nocase
        $m6  = "evilsbedont.de" ascii wide nocase
        $m7  = "trustiseverything.de" ascii wide nocase
        $m8  = "trusteverything.de" ascii wide nocase
        $m9  = "trustaproiam.de" ascii wide nocase
        $m10 = "ethereum-pocket.com" ascii wide nocase
        $d1  = "dstat.countbot.uk" ascii wide nocase
        $d2  = "dstat.st" ascii wide nocase fullword
        $d3  = "l7srv.su" ascii wide nocase
        $d4  = "babykazi.space" ascii wide nocase
        $d5  = "upcheck.cloud" ascii wide nocase
    condition:
        any of ($c*) or 2 of ($m*, $d*)
}

rule YSB_CWM_Loader_ClearGlue_And_Globals
{
    meta:
        description = "Crypto Webminer loader: unobfuscated worker-spawn glue and un-renamed global names (survive re-obfuscation of the same source)"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high for karma.js / perfektweb.js; medium for other builds of the same source"
        why_stable = "the glue between the obfuscated layers is plain text; the obfuscator does not rename top-level globals"
    strings:
        $g1 = "new Worker(URL.createObjectURL(new Blob([\"(\" + function() {" ascii   // karma 79381, perfekt 102389
        $g2 = "}.toString() + \")()\"], {" ascii                                        // karma 1515629, perfekt 1538658
        $g3 = "on_workermsg(e, workerId);" ascii                                        // karma 1515764, perfekt 1538805
        $k1 = "function lifeisall() {" ascii                                            // karma 79309
        $p1 = "function knowingtogood() {" ascii                                        // perfekt 102308
        $k2 = "var CustomP=rightP,Webs=[[" ascii                                        // karma 2411
        $k3 = "MyC=Webs,wigi=MyC" ascii                                                 // karma 2567
        $k4 = "receiveS=[],sendS=[]" ascii                                              // karma 2606
        $p2 = "var CustomPool=rightPool,Websock=[[" ascii                               // perfekt 3097
        $p3 = "MyConnection=Websock" ascii                                              // perfekt 3278
        $s1 = "function starB(" ascii                                                   // both
        $s2 = "function stoB(" ascii                                                    // both
        $s3 = "MyWall=" ascii                                                           // both
    condition:
        ($g1 and $g2 and $g3) or $k1 or $p1 or 2 of ($k2, $k3, $k4) or all of ($p2, $p3) or all of ($s*)
}

rule YSB_CWM_Worker_RandomX_WasmJIT_Glue
{
    meta:
        description = "Crypto Webminer worker layer: plain string-array entries of the RandomX wasm-JIT glue (CRXY) and the multi-algo module (LetsGo/letzfetz)"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high"
        why_stable = "wasm export names and C entry points sit in a plain string array and must keep their spelling to bind to the wasm"
    strings:
        $w1 = "'letzfetz'" ascii                           // karma 1505268, perfekt 1528304
        $w2 = "var CRXY=(" ascii                           // karma 80203, perfekt 464481
        $w3 = "var LetsGo=(" ascii                         // karma 113531, perfekt 497800
        $j1 = "'_rxjit_set_supjit_enabled'" ascii
        $j2 = "'_rxjit_test_generate_static'" ascii
        $j3 = "'__rxAesR'" ascii
        $j4 = "'_rxSetJitEnabled'" ascii
        $j5 = "JIT\\x20self-test\\x20FAILED" ascii         // escaped form as stored in the file
        $j6 = "JIT self-test FAILED" ascii wide            // run-time / decoded form
    condition:
        $w1 or ($w2 and $w3) or 3 of ($j*)
}

rule YSB_CrySpeed_Core_Raw_File_Strings
{
    meta:
        description = "CrySpeed WebGPU SHA-256d stratum core as it sits in the raw library file (plain string array + inline WGSL with \\x20 escapes)"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high"
        why_stable = "stratum agent string, DOM ids, localStorage key and shader text are functional strings; $o1 is an obfuscator-run constant and breaks on re-obfuscation"
    strings:
        $c1 = "'CryptoWebminer/1.0'" ascii                                            // karma 1567976, perfekt 1591022
        $c2 = "'__lh_embed_shims'" ascii
        $c3 = "'lh_engine_pref'" ascii
        $c4 = "'luckyhash01'" ascii                                                // fallback worker name in one code path only
        $c5 = "lh-hash-zeros" ascii
        $h1 = "@compute\\x20@workgroup_size(256)" ascii                               // karma 1542151, perfekt 1565197
        $h2 = "atomicMin(&out_buf[5],\\x20key)" ascii                                 // karma 1546756, perfekt 1569802
        $h3 = "live\\x20ckpool\\x20fork" ascii                                        // perfekt 1567968
        $o1 = "}(_0x36bb,0x7ffc3));" ascii                                            // karma 1516618, perfekt 1539664 (exact build only)
    condition:
        2 of ($c*) or any of ($h*) or $o1
}

rule YSB_CWM_Runtime_Memory_Strings
{
    meta:
        description = "Crypto Webminer strings that exist only after the RC4 string table is decoded, or in renderer memory at run time (JSON frames, labels, shader text)"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high for process-memory and decoded-source scans; these do NOT match the raw library file"
        false_positives = "also matches the mining service's own integration page (it lists the URL parameters and carries the same analytics ID)"
    strings:
        $f1 = "{\"identifier\":\"handshake\",\"pool\":\"" ascii wide
        $f2 = "{\"identifier\":\"solved\",\"workerId\":" ascii wide
        $f3 = "\"test\":\"no\",\"cleaning\":\"no\"}" ascii wide
        $f4 = "\"version\":14,\"intversion\":1337,\"mydomain\":\"" ascii wide
        $f5 = "\"method\":\"mining.subscribe\",\"params\":[\"CryptoWebminer/1.0\",null]}" ascii wide
        $l1 = "Karma Script 20-10-26" ascii wide
        $l2 = "Perfekt Script 20-10-26" ascii wide
        $l3 = "UA-39296755-10" ascii wide
        $l4 = "TabKeepalive" ascii wide
        $u1 = "wss://lokilokitwo.de:10006" ascii wide nocase
        $u2 = "wss://lokilokithree.de:10007" ascii wide nocase
        $q1 = "?nosaj=" ascii wide
        $q2 = "?algy=" ascii wide
        $q3 = "?jason=" ascii wide
        $h1 = "@compute @workgroup_size(256)" ascii wide
        $h2 = "atomicMin(&out_buf[5], key)" ascii wide
    condition:
        any of ($f*) or any of ($u*) or $l1 or $l2 or ($l3 and $l4) or ($h1 and $h2) or (2 of ($q*) and 1 of ($l*))
}

rule YSB_CWM_RandomX_Wasm_JIT_Module
{
    meta:
        description = "The RandomX WebAssembly build embedded in Crypto Webminer: emits wasm at run time (JIT header template) and carries a nested SIMD AES helper module"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "high for this build family; raw-byte strings match the decoded .wasm (file or memory), $b64 matches the JS library"
        why_stable = "the 16-byte v128 constant is the header of every JIT-emitted module; the nested helper keeps its own producers section"
    strings:
        $jit_hdr = { FD 0C 00 61 73 6D 01 00 00 00 01 02 60 02 7E 7E 01 7E FD 0B }   // wasm0 offset 152362
        $helper  = { 00 61 73 6D 01 00 00 00 01 09 01 60 05 7F 7F 7F 7F 7F 00 02 12 01 03 65 6E 76 06 6D 65 6D 6F 72 79 }  // wasm0 offset 233753
        $prod    = "Debian clang" ascii                                                // wasm0 offset 237875
        $feat    = "relaxed-simd" ascii                                                // wasm0 offset 238000
        $rx      = "N7randomx15BytecodeMachineE" ascii
        $b64     = "AGFzbQEAAAABAmACfn4Bfv0LBABBwbwDQQQ6AABB" ascii                    // karma 338705, perfekt 309640
    condition:
        $b64 or $jit_hdr or ($helper and ($prod or $feat)) or ($rx and $prod and $feat)
}

rule YSB_CWM_MultiAlgo_Wasm_Module
{
    meta:
        description = "The second WebAssembly module embedded in Crypto Webminer (Cryptonight family, Argon2/Chukwa, GhostRider, Flex, MinotaurX, x16rt, Allium, CPUpower; mimalloc allocator)"
        author = "Yanky Wilson"
        date = "2026-12-22"
        confidence = "medium-high - string set is specific to this multi-algorithm build"
    strings:
        $a1 = "CPUpower: The number of CPU working or available for proof-of-work mining" ascii   // wasm1 offset 561820
        $a2 = "ghostrider/native" ascii                                                           // wasm1 offset 561985
        $a3 = "flex/native" ascii                                                                 // wasm1 offset 561973
        $a4 = "chukwav2ninja" ascii                                                               // wasm1 offset 562464
        $a5 = "Cryptonight variant 1 needs at least 43 bytes of data" ascii                       // wasm1 offset 562401
        $a6 = "mimalloc" ascii
    condition:
        uint32(0) == 0x6d736100 and 4 of them
}
