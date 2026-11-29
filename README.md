# Agent-Zero-text_editor-file-write
PoC for Arbitrary File Write (CWE-73) in Agent Zero v2 (text_editor). file_ops.py fails to sanitize LLM-controlled paths, allowing arbitrary file creation/overwrite and RCE via malicious scripts. Includes audit report and exp.
