# AdsOS 4.0 Agent 安装分发与 Runner

> 状态：4.0 受信安装脚本与离线测试已投影，托管 Runner 仅做离线静态与单元测试，不代表实机安装验收 | 更新：2026-11-25

本仓只含经过审核的 AdsOS 4.0 受信节点安装脚本（`install/adsos4_agent_install.py`）、其离线单元测试（`install/install_test.py`）、3.0 历史模板参考（`legacy-v3/installer/scripts/node.sh`）、公开范围检查和 Linux 托管 Runner。它不是完整集群或 Agent 服务端源码仓库。

4.0 受信安装入口位于 `install/adsos4_agent_install.py`（从 `cluster-agent` 审定提交投影），使用 Python3 标准库与系统 OpenSSL，在执行任何下载字节之前完成 Ed25519 DSSE 签名、摘要与策略校验，随后走官网真实登记与 `adsos4-agent install-service`。`legacy-v3/installer/scripts/node.sh` 仅为 3.0 冻结参考，不可用于 4.0 安装。

本地安全检查：

```sh
python3 tools/check_public.py
bash -n legacy-v3/installer/scripts/node.sh
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s install -p '*_test.py' -v
```

Runner只验证模板语法和未生成模板的安全拒绝，绝不执行root安装或连接业务服务器。实际Linux安装、内核/NAT兼容、签名下载/升级回退由后续真实专项证明，不以本工作流绿灯冒充。

尚未为脚本新增开源许可证；保留原权利和发布范围，不把SDK的MIT许可证应用到安装器。未包含任何签名私钥、加入凭据、节点二进制或私有配置。
