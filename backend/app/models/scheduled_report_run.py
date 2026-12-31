"""定时报告执行记录（原子占位 + 手动/定时分开记账）。

旧占位靠 scheduled_report_config 的 last_run_date 读-改-写：两个
调度实例/并发触发能同时读到「今天没跑」然后各跑一份；手动
run-now 还会把 last_run_date 写成今天，把当天定时顶掉。

现在每次执行先往本表插一行占位：
- 定时执行 claim_key = ``scheduled:{plan_key}:{run_date}``，唯一约束
  保证同一计划同一天只有一个赢家（并发输家拿 IntegrityError 跳过）；
- 手动执行 claim_key 带 uuid，当天可多次，与定时互不影响，也不碰
  配置里的 last_run_date；
- status=running 的存活以 heartbeat_at 为准：执行期间后台线程定期
  刷新，心跳失效（或超过最大运行时间）才视为进程死在半路，可被
  原子回收重跑；心跳新鲜的长任务不回收（见
  services/scheduled_report.py）。
"""
from sqlalchemy import Column, DateTime, Integer, String, UniqueConstraint

from app.models.base import Base
from app.utils.timezone import local_now


class ScheduledReportRun(Base):
    """巡检报告一次执行的占位与结果。"""

    __tablename__ = "scheduled_report_runs"
    __table_args__ = (
        UniqueConstraint("claim_key", name="uq_scheduled_report_runs_claim_key"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    # 原子占位键：scheduled:{plan}:{date} / manual:{plan}:{date}:{uuid}
    claim_key = Column(String(128), nullable=False, index=True)
    plan_key = Column(String(64), nullable=False, default="default")
    run_date = Column(String(20), nullable=False, index=True)  # YYYY-MM-DD
    trigger = Column(String(20), nullable=False, default="scheduled")  # scheduled|manual
    status = Column(String(30), nullable=False, default="running")
    report_id = Column(Integer, nullable=True)
    detail = Column(String(500), default="")
    # 时间列一律 naive 北京时间（local_now），不用 datetime.now 跟宿主机 TZ
    started_at = Column(DateTime, nullable=False, default=local_now)
    # 执行心跳：claim 时=started_at，执行期间线程每 30s 刷新；
    # 回收判定看它，不看 started_at（长任务不误杀）。存量行迁移回填。
    heartbeat_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=local_now)
    updated_at = Column(DateTime, default=local_now, onupdate=local_now)
