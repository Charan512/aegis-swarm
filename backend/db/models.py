from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text

from db.database import Base


class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String, nullable=False)
    status = Column(String, default="pending")  # pending / scanning / complete / failed
    current_stage = Column(String, nullable=True)
    progress_message = Column(String, nullable=True)
    source_url = Column(String, nullable=True)
    repo_path = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    launch_score = Column(Integer, nullable=True)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    agent = Column(String, nullable=False)
    severity = Column(String, nullable=False)  # critical / high / medium / low / info
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    file_path = Column(String, nullable=True)
    line_number = Column(Integer, nullable=True)
    status = Column(String, default="open")  # open / false_positive / accepted_risk / resolved
    created_at = Column(DateTime, default=datetime.utcnow)
    # AI-suggested fix (remediation agent); all null when there is none
    fix_before = Column(Text, nullable=True)
    fix_after = Column(Text, nullable=True)
    fix_explanation = Column(Text, nullable=True)
    fix_effort = Column(String, nullable=True)  # trivial / low / medium / high


class AttackChain(Base):
    __tablename__ = "attack_chains"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String, nullable=False)
    finding_ids = Column(String, nullable=True)  # comma-separated Finding ids
    created_at = Column(DateTime, default=datetime.utcnow)


class GeneratedTest(Base):
    __tablename__ = "generated_tests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id"), nullable=False, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=True)
    kind = Column(String, nullable=False)  # auth / injection / other
    framework = Column(String, nullable=False)  # pytest / jest
    file_name = Column(String, nullable=False)
    title = Column(String, nullable=False)
    code = Column(Text, nullable=False)
    runnable = Column(Boolean, default=True)
    note = Column(Text, nullable=True)
    source = Column(String, nullable=False)  # template / ai
    created_at = Column(DateTime, default=datetime.utcnow)
