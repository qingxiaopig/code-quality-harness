# V1.1 Sprint 1 对照与验收

本轮只修改 Harness。原先已有通用许可证、文档、地址和依赖扫描，FastAPI 静态路由和 CORS 检查，以及审计到整改计划的结构化链路。缺少模板交叉验证与 Import／声明对照。仓库原先未找到独立的七份 SKILL.md，本轮新增三个受影响 Skill 的操作说明。其余 Skill 继续使用现有 Python 入口。

| 第三方条目 | 检测或复核路径 | 本轮范围 |
|---|---|---|
| 1 版权、LICENSE、NOTICE | License Inventory 与权利人复核 | 复用原路径，Sprint 2 补强 |
| 2 README 地址和内部名称 | FIXED-IP；内部名称由授权词表和人工复核 | 地址复用，名称留待 Sprint 2 |
| 3 示例 docstring 地址 | FIXED-IP | 已有回归复用 |
| 4 模板漂移 | CFG-002 查缺项，CFG-003 查字面默认差异和重复键 | Sprint 1 |
| 5 内网默认地址 | FIXED-IP、FIXED-ENDPOINT、FIXED-PORT | 已有回归复用 |
| 6 领域本体及专属数据 | 资产清单与权属审阅 | Sprint 2 |
| 7 配置类过重 | 结构指标加维护者复核 | Sprint 2 |
| 8 编译主流程过长 | 现有质量扫描与架构复核 | Sprint 2 补类级分析 |
| 9 存储实现泄漏 | 调用链复核，区分具体实现和工厂抽象 | Sprint 2 |
| 10 后端兼容边界 | 依赖、适配器和声明对照，再做真实后端测试 | Sprint 2 |
| 11 FastAPI 重复路由 | ARC-DUPLICATE-ROUTE，含两个注册位置 | 静态复用，Sprint 1 补端到端 |
| 12 CORS 与懒初始化 | 已有 CORS 静态记录，锁和并发行为需验证 | Sprint 3 |
| 13 包初始化文件过重 | 源码模型分布与导入图审阅 | Sprint 2、3 |
| 14 可选依赖缺失或顶层导入 | DEP-001，区分 extras、可选声明及导入守卫 | Sprint 1 |
| 15 固定端口及 shell 调用 | FIXED-PORT、UNSAFE-CALL、Bandit | 复用 |
| 16 导入副作用 | 状态机与隔离导入验证 | Sprint 3 |
| 17 异常吞没 | 已有 EMPTY-EXCEPT，传播链需动态验证 | Sprint 3 |

## 本轮边界

模板扫描支持静态环境变量读点、字面默认值、明确别名及条件旗标。只有显式关闭的条件会跳过对应配置项。没有模板时没有可比对对象。它不运行目标模块，无法确认禁用组件是否仍连接服务，复杂映射、插值和其他语言留待补充。

依赖对照支持静态 Python 项目清单。环境标记、锁文件解析、传递依赖及动态 Import 仍需真实环境验证。发行包名推断属于候选，别名可由项目显式提供。静态路线冲突说明需要审查注册及接口行为，完整路由可达性和 OpenAPI 验证仍需目标运行时。

本轮未增加修复配方、验证 Runner 新检查或发布门禁自动结论。没有运行 Patch 和关闭 Issue 的自动化路径。

## 实际验收

| 命令 | 结果 | 退出码 |
|---|---|---:|
| `python -m pytest -p no:cacheprovider --basetemp <工作区临时目录> -q tests` | 109 通过，无跳过 | 0 |
| `python -m ruff check --no-cache src tests` | 通过 | 0 |
| `python -m ruff format --check --no-cache src tests` | 通过 | 0 |
| `python -m mypy src/` | 73 个源码文件通过 | 0 |

新增用例覆盖平铺和 `src/` 两种布局，检查缺项、默认值差异、别名、条件开关、可选依赖、重复路由以及未知执行选项拒绝。端到端用例验证静态发现进入结构化 Issue 和整改 DAG，并复扫调整后的合成项目。
