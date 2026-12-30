// AgentGuard npm static signals. "manifest" rules apply only to package.json.
// The two script rules are independent of the package name and version.
rule NPM_Athena_Hooks_Install : manifest {
    strings:
        $name = /"name"\s*:\s*"@athena-ui-components\/hooks"/
        $version = /"version"\s*:\s*"0\.2\.14"/
        $scripts = /"scripts"\s*:\s*\{/
        $pre = /"preinstall"\s*:\s*"\s*node\s+(\.\/)?index\.js\s*"/
        $post = /"postinstall"\s*:\s*"\s*node\s+(\.\/)?index\.js\s*"/
    condition:
        all of them
}

rule NPM_Athena_OAST_Profile {
    strings:
        $host = /os\s*\.\s*hostname\s*\(/
        $user = /os\s*\.\s*userInfo\s*\(/
        $context_env = /Object\s*\.\s*keys\s*\(\s*process\s*\.\s*env\s*\)/
        $context_ip = /os\s*\.\s*networkInterfaces\s*\(/
        $context_org = "registered_org"
        $oast = ".oast.pro" nocase
        $http = /http\s*\.\s*request\s*\(/
        $base64 = "base64" fullword nocase
        $dns = "nslookup" fullword nocase
        $exec = /execSync\s*\(/
    condition:
        $host and $user and 1 of ($context_*) and $oast and
        (($http and $base64) or ($dns and $exec))
}

rule NPM_Athena_Discord_Profile {
    strings:
        $host = /os\s*\.\s*hostname\s*\(/
        $user = /os\s*\.\s*userInfo\s*\(/
        $context_ip = /os\s*\.\s*networkInterfaces\s*\(/
        $context_org = "registered_org"
        $context_domain = "ad_domain"
        $service = "discord.com" nocase
        $webhook = "/api/webhooks/" nocase
        $request = /https\s*\.\s*request\s*\(/
        $method = "POST" fullword nocase
    condition:
        $host and $user and 1 of ($context_*) and
        $service and $webhook and $request and $method
}
