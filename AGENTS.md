# 公开分发与Runner工作指引

仅允许publication.json登记的脚本/SDK及本仓工具、文档、测试。不得复制完整服务端、私有运行配置、源码仓历史、服务器地址或凭据。公开仓库不是新的业务模块。

legacy-v3是明确标注的3.0参考投影，不代表4.0安装/显示/集成通过；不运行真正安装。来源与公开文件变更须重建并审查publication.json，秘密扫描必须通过。Runner仅GitHub托管，固定完整action SHA、最小只读权限和超时，不提供私有secret、自托管Runner、pull_request_target或生产访问。不得设置Git作者；提交沿用环境身份，身份缺失时报告，不绕过。公开上传仅限本仓专用内容且须审查。
