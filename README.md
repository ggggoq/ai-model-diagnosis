# AI模型出错诊断

自动判断本机 AI 模型（GPT / Gemini）调用失败属于「网络问题」还是「授权问题」，并分别给出处理手段。

支持 **OpenCode / OpenChamber** 与 **DeepSeek Harness（dsh）** 两种环境，数据源自动识别，不绑定账号。

## 功能

| 模块 | 检查内容 |
|---|---|
| OpenAI 网络 | 系统代理、TUN 网卡、DNS、`chatgpt.com` 出口、`auth.openai.com` 可达性 |
| OpenAI 授权 | 凭据方式 / 到期时间 / 历史 403 / `codex/models` token 探测 |
| Gemini 网络 | **Gemini 出口地区判定**（Cloudflare trace）、**Gemini 地区实测**（经 agy.exe 真实发一条最小请求，Google 返回 400 `User location is not supported` 时直接判网络问题）、**TUN 网卡模式判定**、Google 端点可达性 |
| Gemini 授权 | 凭据方式 / 到期 / `tokeninfo` 探测 / 日志中的 Gemini 报错 |

判定规则：

- 任一网络层不通 → **网络问题**（Gemini 出口在不支持地区会单独标红提示换节点）
- 网络通 + 任一 token 失败 → **授权问题**
- 全通 → **正常**

## 数据源自动识别

| 环境 | 读取的凭据位置 |
|---|---|
| OpenCode / OpenChamber | `%USERPROFILE%\.local\share\opencode\opencode.db` |
| DeepSeek Harness | `%USERPROFILE%\.dsh\.credentials.yaml`（OpenAI）<br>`%USERPROFILE%\.dsh\agy-accounts\.primary-credential.json`（Gemini / Antigravity） |

两者都不存在时只做网络检测，不会误报授权故障。


## 下载

- Release（Windows 单文件 exe）：https://github.com/ggggoq/ai-model-diagnosis/releases/latest
- 直接下载 exe：https://github.com/ggggoq/ai-model-diagnosis/releases/latest/download/ai-model-diagnosis.exe

## 使用

- **直接运行**：双击 `AI模型出错诊断.exe`（或 `AI模型出错诊断.pyw`），自动检测
- **命令行检测**：
  ```bat
  AI模型出错诊断.exe --check
  ```
  窗口程序没有控制台，结果写到 exe 同目录的 `诊断结果.txt`
- **源码直接跑**：需 Windows + Python 3（自带 tkinter）
  ```bat
  python AI模型出错诊断.pyw --check
  ```

## 打包 exe

```bat
pip install pyinstaller
python build_exe.py
```
产物在 `dist\AI模型出错诊断.exe`（单文件，目标机器无需安装 Python）。

## 环境要求与说明

- 仅支持 Windows（依赖注册表、PowerShell、`ms-settings:`）
- 代理软件无关：只要系统代理在监听或 TUN 网卡存在即可；TUN 网卡按名称识别（Wintun / Clash / Mihomo / Sing-box / WireGuard / V2Ray / Xray / Karing / Hiddify 等）
- Gemini 不支持地区黑名单：CN / HK / MO / RU / BY / IR / KP / SY / CU
- 本工具只读检测，不会修改任何凭据；授权修复按钮调用 `opencode auth login`（仅 OpenCode 环境）
