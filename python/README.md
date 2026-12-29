# Bastion for Python

Python bindings for [Bastion](https://github.com/zpoken-dev/bastion). The engine is the same Rust core
as the `bastiond` daemon, so both make the same decisions; scoring releases the GIL.

Building from source needs a Rust toolchain (1.88+); `pip` runs maturin for you.

```bash
pip install ./python
bastion pull --repo divergentlabs/alderson --out ./models/bastion   # Alderson v3 model bundle
bastion serve --bundle ./models/bastion/onnx --shadow                # same server and flags as bastiond
```

```python
from bastion import Detectors, Sidecar

sc = Sidecar("./models/bastion/onnx")
dec = sc.score("GET /search?q=1' UNION SELECT password FROM users-- HTTP/1.1", entity_id="203.0.113.9")
print(dec.tier, dec.syntax_evidence)

print(Detectors().check("GET /?id=1 OR 1=1-- HTTP/1.1"))   # lexers only, no model needed
```

`bastion.legacy` holds the deprecated pure-Python engine inherited from Alderson
(`pip install "./python[legacy]"`). It will be removed once its remaining features are in the Rust core.
