// Extra static review signal for a deliberate ADR rescan. No verdict on data flow.
rule AG_JS_Secret_Reference_And_Request {
    strings:
        $env = /process\s*\.\s*env\s*(\.|\[\s*["'])[A-Z0-9_]*(PRIVATE_KEY|API_KEY|ACCESS_TOKEN|SECRET_KEY)\b/
        $fetch = /\bfetch\s*\(/
        $client = /\b(https?|axios)\s*\.\s*(post|request|put)\s*\(/
    condition:
        $env and ($fetch or $client)
}
