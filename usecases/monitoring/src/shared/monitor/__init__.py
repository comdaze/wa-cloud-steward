"""Shared logic for the continuous-monitoring stack (design: docs/design/monitoring-phase1.zh-CN.md).

Pure modules (no AWS calls): common, plans, schedule, keys, lifecycle, trend,
alerts, exceptions. ``store`` wraps DynamoDB and S3.
"""
