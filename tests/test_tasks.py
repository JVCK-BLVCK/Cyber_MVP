import pytest
import asyncio

from app.storage_db import save_scan, load_scan
from app.tasks import spawn_background_task, _background_tasks
from fastapi.testclient import TestClient


def test_memory_profile():
    """
    This test is designed to profile memory usage during the execution of the test suite.
    It uses the tracemalloc module to take a snapshot of memory allocations and prints the top 10
    lines of code that are responsible for the most memory usage.
    Run with -k "test_memory_profile" -s to see the output in the console.
    """
    import tracemalloc

    pytest.skip("Memory profiling test - run with -k 'test_memory_profile' -s to see output")
    # Start tracing memory allocations
    tracemalloc.start()

    # Run some code that you want to profile here
    # For example, you can call some functions or run some tests

    # Take a snapshot of memory allocations
    snapshot = tracemalloc.take_snapshot()

    # Get statistics about memory usage
    top_stats = snapshot.statistics("lineno")

    print("[ Top 10 ]")
    for stat in top_stats[:10]:
        print(stat)


def test_health_check_returns_200():
    """Health check must work without authentication."""
    from app.main import app
    with TestClient(app) as unauth_client:
        response = unauth_client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_health_check_not_rate_limited(with_rate_limiting):
    """Orchestrators poll frequently — health check must never 429."""
    from app.main import app
    with TestClient(app) as client:
        responses = [client.get("/health").status_code for _ in range(20)]
    assert 429 not in responses


async def test_spawn_returns_a_task():
    async def quick():
        return "done"
    
    task = spawn_background_task(quick())
    await task
    assert task.result() == "done"


async def test_task_is_removed_from_set_after_completion():
    async def quick():
        pass

    task = spawn_background_task(quick())
    await task
    await asyncio.sleep(0)   # let the done-callback fire
    assert task not in _background_tasks


async def test_exception_is_logged_not_raised_to_caller():
    async def boom():
        raise ValueError("scan exploded")
    
    task = spawn_background_task(boom())
    await asyncio.sleep(0.05)   # let the task run and the callback fire
    assert task.done()
    assert isinstance(task.exception(), ValueError)

async def test_shutdown_marks_pending_scan_as_failed(use_in_memory_storage):
    from app.tasks import spawn_background_task, shutdown_pending_scans

    # Seed directly into storage a scan that is in progress, so we can test shutdown behavior
    use_in_memory_storage["shutdown-test"] = {
        "scan_id": "shutdown-test", 
        "target": "https://example.com",
        "status": "in_progress", 
        "timestamp": "2024-01-01T10:00:00",
        "error": None, 
        "results": []
    }

    async def never_finishes():
        await asyncio.sleep(999)

    spawn_background_task(never_finishes(), scan_id="shutdown-test")
    interrupted = await shutdown_pending_scans(grace_period=0.1)

    assert "shutdown-test" in interrupted
    loaded = use_in_memory_storage.get("shutdown-test")
    assert loaded is not None, "Scan data should still exist in storage after shutdown"
    assert loaded["status"] == "failed" # pyright: ignore[reportOptionalSubscript]
    assert "shut down" in loaded["error"].lower() # pyright: ignore[reportOptionalSubscript]

async def test_shutdown_handles_multiple_pending_scans_independently(use_in_memory_storage):
    """
        Multiple scans pending at shutdown must each get their own correct failed status
        no cross-contamination between scan_ids.
    """
    from app.tasks import spawn_background_task, shutdown_pending_scans

    for sid in ["scan-a", "scan-b", "scan-c"]:
        use_in_memory_storage[sid] = {
            "scan_id": sid, 
            "target": f"https://{sid}.com",
            "status": "in_progress", 
            "timestamp": "2024-01-01T10:00:00",
            "error": None, 
            "results": []
        }
    
    async def never_finishes():
        await asyncio.sleep(999)

    for sid in ["scan-a", "scan-b", "scan-c"]:
        spawn_background_task(never_finishes(), scan_id=sid)

    interrupted = await shutdown_pending_scans(grace_period=0.1)

    assert set(interrupted) == {"scan-a", "scan-b", "scan-c"}
    for sid in ["scan-a", "scan-b", "scan-c"]:
        loaded = use_in_memory_storage.get(sid)
        assert loaded is not None, f"Scan data for {sid} should still exist in storage after shutdown"
        assert loaded ["status"] == "failed" # pyright: ignore[reportOptionalSubscript]
        assert loaded ["target"] == f"https://{sid}.com" # pyright: ignore[reportOptionalSubscript]

async def test_shutdown_with_no_pending_tasks_returns_empty_list():
    from app.tasks import shutdown_pending_scans
    assert await shutdown_pending_scans(grace_period=0.1) == []


