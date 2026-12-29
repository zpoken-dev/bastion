# Bastion Python Runtime

Zero-PyTorch ONNX Runtime package for [Bastion](https://github.com/zpoken-dev/bastion).

Install and pull weights from Hugging Face:

```bash
pip install ./python
bastion-pull --repo divergentlabs/alderson --out ./models/bastion
python -m bastion.runtime --bundle ./models/bastion/onnx --host 0.0.0.0 --port 8080
```

See the repository README for benchmarks, API endpoints, and deployment options.
