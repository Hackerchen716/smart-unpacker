from setuptools import setup, find_packages

setup(
    name="smart-unpacker",
    version="1.0.0",
    author="hackerchen716",
    description="智能自动化脱壳工具 - 多引擎融合检测与脱壳",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    url="https://github.com/hackerchen716/smart-unpacker",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "pefile>=2024.8.26",
        "lief>=0.14.0",
        "capstone>=5.0.0",
        "unicorn>=2.0.0",
        "yara-python>=4.3.0",
        "rich>=13.0.0",
        "colorama>=0.4.6",
    ],
    entry_points={
        "console_scripts": [
            "smart-unpacker=smart_unpacker:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Topic :: Software Development :: Disassemblers",
    ],
    include_package_data=True,
    package_data={
        "": ["signatures/*.yar", "signatures/*.yara"],
    },
)
