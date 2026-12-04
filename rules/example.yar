rule mz_header : format {
  meta:
    description = "file starts with an MZ header"
    severity = "low"
  strings:
    $mz = { 4D 5A }
  condition:
    $mz at 0
}
rule packed_upx : packer {
  meta:
    description = "UPX section names present"
    severity = "medium"
  strings:
    $a = "UPX0" ascii
    $b = "UPX1" ascii
  condition:
    any of them
}
rule has_pdb : debug {
  meta:
    description = "debug path left in the file"
    severity = "info"
  strings:
    $pdb = /[A-Za-z]:\\\\[^\\x00]{1,120}\\.pdb/ ascii nocase
  condition:
    $pdb
}
