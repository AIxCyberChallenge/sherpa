# ahem
Automated Harness Expansion Methodology

The Team at Kudu used AI to evaluate Fuzz coverage in OSS Fuzz projects. We then
used agentic AI to generate harnesses that addressed the lacking fuzzer
coverage.

Through these techniques we were able to produce a new harnesses as well as
corrasponding crashing fuzzer inputs. Each fuzzer crash is outlined in the table
below. 

# Automatically Produced Crashes

| Bug Type                             | CWE     | Repo Count |
|--------------------------------------|---------|------------|
| Uncontrolled memory allocation (DoS) | CWE-770 | 9          |
| Heap buffer overflow                 | CWE-122 | 4          |
| Null pointer dereference             | CWE-476 | 1          |
| Out-of-bounds string replacement     | CWE-787 | 1          |
| Performance hang                     | CWE-834 | 1          |
| Infinite loop (DoS)                  | CWE-835 | 1          |
| Double-free                          | CWE-415 | 1          |
| Uninitialized memory read            | CWE-908 | 1          |
| Stack buffer underflow               | CWE-124 | 1          |
| Off-by-one heap buffer overflow      | CWE-193 | 1          |


From these crashes, human engineers went through a triage and validation process
to produce a set of legitament bugs. In the table below we show the validated
bugs. 

# Validated Bugs

| Bug Type                             | CWE     | Repo Count |
|--------------------------------------|---------|------------|
| Uncontrolled memory allocation (DoS) | CWE-770 | 5          |
| Heap buffer overflow                 | CWE-122 | 3          |
| Infinite loop (DoS)                  | CWE-835 | 1          |
| Double-free                          | CWE-415 | 1          |
| Uninitialized memory read            | CWE-908 | 1          |