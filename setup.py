from setuptools import setup, find_packages

setup(
    name="vpn-log-analyzer",
    version="1.0.0",
    description="VPN connection log anomaly analyzer - impossible travel, brute force, long sessions, large transfers",
    packages=find_packages(),
    install_requires=[],
    entry_points={"console_scripts": ["vpnlog=vpnlog.cli:main"]},
    python_requires=">=3.10",
)
