/* YARA rules for the CyberOps Nexus lab. They match BENIGN training markers only. */
rule NEXUS_Benign_Test_Marker
{
    meta:
        description = "Benign lab sample carrying the Nexus training marker"
        author = "CyberOps Nexus"
        classification = "training"
    strings:
        $m = "NEXUS-BENIGN-TRAINING-SAMPLE" ascii wide
    condition:
        $m
}

rule NEXUS_Suspicious_Script_Pattern
{
    meta:
        description = "Benign script fixture imitating download-and-execute wording (no executable logic)"
        classification = "training"
    strings:
        $a = "Invoke-WebRequest" ascii nocase
        $b = "Start-Process" ascii nocase
        $c = "NEXUS-FIXTURE" ascii
    condition:
        $c and ($a and $b)
}
