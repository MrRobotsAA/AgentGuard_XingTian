// AgentGuard npm review signals. Static co-occurrence only, no claim of execution.
rule NPM_Remote_Template_Render {
    strings:
        $request = /fetch\s*\(/
        $url = /https?:\/\/[0-9]{1,3}(\.[0-9]{1,3}){3}[:\/]/
        $response = /\.text\s*\(/
        $render = /ejs\s*\.\s*render\s*\(/
    condition:
        all of them
}

rule NPM_Interactive_Input_Post {
    strings:
        $stdin = "process.stdin"
        $prompt = /\.question\s*\(/
        $post = /\.post\s*\(/
        $decode = "Buffer.from"
        $encoding = "base64" nocase
    condition:
        all of them
}

rule NPM_Secret_Env_And_Network {
    strings:
        $env = /process\s*\.\s*env\b/
        $secret = /PRIVATE_KEY|SECRET_KEY|MNEMONIC|SEED_PHRASE/ nocase
        $net = /fetch\s*\(|\.post\s*\(/
        $method = "POST" fullword nocase
        $encode = "base64" nocase
    condition:
        all of them
}

rule NPM_External_Dependency {
    strings:
        $deps = /"(dependencies|optionalDependencies)"\s*:\s*\{[^}]{0,4096}"\s*:\s*"(git\+|git:|github:|https?:\/\/)/ nocase
    condition:
        $deps
}
