# AdsOS 4.0 Agent 安装分发与 Runner

> 状态：公开投影已准备，4.0安装实现及远程Runner未执行 | 更新：2026-11-14

本仓只含Agent节点安装脚本参考、公开范围检查和Linux托管Runner。它不是完整集群或Agent服务端源码仓库。

当前脚本是3.0冻结提交的未渲染模板，位于legacy-v3/installer/scripts/node.sh。它仍引用旧面板入网流程，不能作为4.0客户安装命令。正式4.0脚本由AGT-05/BASE-02/USR-02完成，须走签名、真实登记、额度与安装回执链。

本地安全检查：

```sh
python3 tools/check_public.py
bash -n legacy-v3/installer/scripts/node.sh
python3 -m unittest discover -s tests -v
```

Runner只验证模板语法和未生成模板的安全拒绝，绝不执行root安装或连接业务服务器。实际Linux安装、内核/NAT兼容、签名下载/升级回退由后续真实专项证明，不以本工作流绿灯冒充。

尚未为脚本新增开源许可证；保留原权利和发布范围，不把SDK的MIT许可证应用到安装器。未包含任何签名私钥、加入凭据、节点二进制或私有配置。
