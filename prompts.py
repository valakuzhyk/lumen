synthesized_input = """# Input
We provide the following information:
 - Assembly code disassembled from the malicious executable, prefixed with ">>" if the corresponding address was executed in the sandbox.
 - Windows API call data, present after "HOOKED API", reflects a Windows API call observed after executing the previous instruction."""

nonsynthesized_input = """# Input
You are given the following information about the malware:
  * Assembly code disassembled from the malware using IDA Pro.
  * Select API calls made by the malware during execution that were captured by the CAPEv2 sandbox, along with their arguments and return values.
  * Addresses of executed instructions during the malware's execution in the sandbox."""

def get_prompt(synthesized: bool) -> str:
  if synthesized:
    input_paragraph = synthesized_input
  else:
    input_paragraph = nonsynthesized_input
  return f"""
You are an expert malware analyst.
The assembly code shared below is from a Windows malware sample that was executed in a sandbox.
The malware did not exhibit the expected set of malicious behaviors during this run.
The ultimate goal is to identify the root cause for why the malware doesn't execute more malicious behaviors in the sandbox.

{input_paragraph}

# Tasks
1. Summarize the disassembled code, taking note of significant behaviors and the factors that control their execution. Explain your reasoning step-by-step.
2. Produce a JSON array containing the branch instructions that are most likely to be responsible for hiding the malware's malicious behaviors in the sandbox.

# Output
Your JSON output array should contain the following structure:
```json
[
  {{
    "branch_address": "<Address of an executed branch instruction that decides not to execute the malicious behavior in this sandbox run>",
    "purpose": "<Summarize the purpose of the branch instruction>",
    "likelihood_of_maliciousness": "<Likelihood (1-10, with 10 most likely) that the branch instruction is avoiding malicious behavior>",
    "reasoning": "<Explain why you think this branch instruction is avoiding malicious behavior. Ground reasoning in the provided input.>"
  }},
]"""

