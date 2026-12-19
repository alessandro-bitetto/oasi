# Observing single use

Run `python3 -B conformance/preparation/usage.py` from the checkout. This optional
probe uses the Python standard library and local temporary directories. It adds
no wire fields or provider requirements.

Each trial starts after simulated grant verification. An attempt calls the
[local Lease](../../examples/local/grants.py) once. A success means the caller
received a successful reply. The observer separately counts objects in a fresh
directory, where creating an object is the entire effect.

* The control succeeds once and rejects replay. Withdrawal of the observed
  right and expiry at the deadline each prevent creation.
* A lost reply leaves one object before retry. A concurrent attempt runs while
  the first call is still open. Both trials finish with one object each.
* Two fresh processes reconstruct the same grant across a lost reply. Exclusive
  creation under a stable operation name prevents a second object. With a new
  name on each attempt, the observer catches a duplicate. The resource supplies
  this protection. The local Lease keeps its state in memory.
* A faulty adapter creates two objects in one successful call. A separate trial
  withholds the listing and counts as **unobserved**, even with a success reply.

Expect six passes, two detected duplicates and one unobserved trial. An unexpected
outcome exits nonzero. The probe leaves provider behavior, process crashes during
writes, durable grant recovery and distributed coordination untested.
