# Security Policy（安全政策）

## 项目性质说明

本仓库包含面向特定 MediaTek（联发科）平台的安全研究与提权工具代码。提权原语基于公开已知的
CVE-2020-0069 以及针对加固版指令校验白名单的接口层研究。因此，「程序能获取 root / 覆盖并恢复
`modprobe_path`」属于本工具的**预期设计功能**，不视为本项目的安全漏洞。

## 属于本项目安全漏洞的问题（请报告）

1. **目录边界突破**：通过构造包名、特殊目录名、符号链接或挂载点，诱导删除逻辑越界操作到预期目录以外；
2. **本机接口未授权滥用**：本机 root 服务令牌校验或权限控制存在缺陷，导致其它低权限进程绕过校验使用 root 功能；
3. **`modprobe_path` 恢复缺陷**：提权异常路径未能恢复原值，造成系统后续模块加载异常；
4. **非预期内存破坏或资源泄漏**。

## 如何报告

- 推荐通过 GitHub **Security Advisories（私密安全公告）** 提交：
  仓库主页 → **Security** 标签 → **Report a vulnerability**。
  （仓库所有者请在 Settings → Security → Advanced Security 中开启 Private vulnerability reporting。）
- 报告中请注明：测试机型/SoC、内核版本（`uname -r`）、commit 版本、复现步骤与期望的安全行为。
- 在补丁发布前请勿公开披露未修复的安全缺陷细节。

## 支持版本

仅维护最新 release 与主分支代码；历史版本不再单独提供安全修复。

## 安全使用义务

- 删除类操作不可逆，请先备份目标 APK 与数据；
- **注意黑名单边界**：命令行二进制的内置黑名单仅含 `android`、`com.android.systemui`、`com.android.packageinstaller`、`com.android.settings`、`com.android.shell` 五个系统包，**不会自动识别桌面（Launcher）、当前输入法与车控应用**——命令行或自写脚本调用时务必自行过滤；Releases 附带的图形壳 APK 虽在界面层只列第三方应用并额外保护默认桌面与输入法，也请避开语音与车控关键服务；
- 不要直接改写受 AVB / dm-verity 保护的只读系统分区文件；
- 仅限本人所有或已获明确授权的设备。
