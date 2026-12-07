# 代码质量审查清单（QUALITY）

> 供人工语义确认时加载。确定性扫描覆盖：吞异常、宽泛 catch、循环内外部调用
> （`ERR-SEM-001/002`、`PERF-SEM-001`）。

## 错误处理（Error Handling）
- [ ] 空 `except` / 仅 `pass` / 只打日志的 catch（吞异常，`ERR-SEM-001`）
- [ ] `except Exception` / `except BaseException` 兜底（`ERR-SEM-002`）
- [ ] 对可失败的 I/O、网络、解析缺少异常处理
- [ ] 异步任务错误未传播（未捕获 / 无错误边界）
- 危险示例：
  ```python
  try:
      submit()
  except ValueError:
      pass                      # 吞异常：确定性命中 ERR-SEM-001
  except Exception:
      logger.warning("failed")  # 宽泛 catch：确定性命中 ERR-SEM-002
  ```
- 自问：操作失败时调用方会知道吗？日志里能定位根因吗？

## 性能（Performance）
- [ ] 循环体内调用数据库 / 网络（N+1，`PERF-SEM-001`）
- [ ] 热路径中的正则编译、JSON 解析、加密等重操作
- [ ] 无界集合增长、大文件整读、循环内字符串拼接
- 危险示例：
  ```python
  for item in ids:
      rows.append(sqlite3.connect("db").execute("SELECT 1"))  # N+1
  ```
- 自问：数据量放大 10x/100x 会怎样？这步能批量或缓存吗？

## 确认与导出
- 每条确认项给出 `path:line` + 修复建议；无法确认的标记 `未覆盖`。
