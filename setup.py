from setuptools import setup


setup(
    name="axios-supply-chain-check",
    version="0.1.0",
    description="Scan repositories for suspicious npm package/version indicators.",
    scripts=["axios-supply-chain-check.py"],
    install_requires=[],
    python_requires=">=3.9",
)
