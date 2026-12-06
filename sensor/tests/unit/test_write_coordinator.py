"""The write coordinator: one owner for each write transaction on the shared
connection, and the guard that refuses every other way to write."""

from __future__ import annotations

import ast
import asyncio
import contextvars
import logging
import re
from pathlib import Path

import pytest

from squirrelops_home_sensor.__main__ import open_db
from squirrelops_home_sensor.db import coordinator as coordinator_module
from squirrelops_home_sensor.db.coordinator import (
    CoordinatedConnection,
    TransactionControlError,
    WriteOutsideTransactionError,
    connect_database,
    coordinator_for,
    split_statements,
    transaction,
)

_TRANSACTION_SQL = re.compile(
    r"\s*(BEGIN(\s+(DEFERRED|IMMEDIATE|EXCLUSIVE))?(\s+TRANSACTION)?|COMMIT|END"
    r"|ROLLBACK(\s+TO\b.*)?|SAVEPOINT\s+\w+|RELEASE(\s+SAVEPOINT)?\s+\w+)\s*;?\s*$",
    re.IGNORECASE,
)
SENSOR_SRC = Path(__file__).resolve().parents[2] / "src" / "squirrelops_home_sensor"


@pytest.fixture
async def db():
    connection = await connect_database(":memory:")
    async with transaction(connection):
        await connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    yield connection
    await connection.close()


async def _values(db) -> list[str]:
    cursor = await db.execute("SELECT v FROM t ORDER BY id")
    return [row[0] for row in await cursor.fetchall()]


@pytest.fixture
def production_guard():
    """The guard exactly as production runs it: no test-fixture seeding."""
    coordinator_module.set_test_mode(False)
    yield
    coordinator_module.set_test_mode(True)


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------


async def test_a_transaction_commits_on_a_clean_exit(db) -> None:
    async with transaction(db):
        await db.execute("INSERT INTO t (v) VALUES ('a')")
    assert await _values(db) == ["a"]
    assert not db.in_transaction


async def test_an_exception_rolls_the_transaction_back(db) -> None:
    with pytest.raises(ValueError):
        async with transaction(db):
            await db.execute("INSERT INTO t (v) VALUES ('a')")
            raise ValueError
    assert await _values(db) == []
    assert not db.in_transaction and not db.coordinator.locked()


async def test_a_cancelled_holder_rolls_back_and_releases(db) -> None:
    started = asyncio.Event()

    async def holder() -> None:
        async with transaction(db):
            await db.execute("INSERT INTO t (v) VALUES ('half')")
            started.set()
            await asyncio.Event().wait()

    task = asyncio.create_task(holder())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await _values(db) == []
    assert not db.in_transaction and not db.coordinator.locked()


async def test_a_cancellation_during_the_commit_waits_for_it_and_keeps_the_data(db) -> None:
    """The commit runs to completion; the cancellation is delivered after it,
    and what committed is announced."""
    announced: list[str] = []
    gate = asyncio.Event()
    original = db._submit

    def slow_commit(mode, fn, args, kwargs, *, raw=False):
        future = original(mode, fn, args, kwargs, raw=raw)
        if getattr(fn, "__name__", "") == "_commit":
            gate.set()
        return future

    db._submit = slow_commit

    async def holder() -> None:
        async with transaction(db) as tx:
            await db.execute("INSERT INTO t (v) VALUES ('kept')")
            tx.after_commit(lambda: announced.append("kept"))

    task = asyncio.create_task(holder())
    await gate.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await _values(db) == ["kept"]
    assert announced == ["kept"]
    assert not db.coordinator.locked()


@pytest.mark.parametrize("step", ["_begin", "_savepoint"])
async def test_a_cancellation_while_a_transaction_begins_leaves_nothing_open(db, step) -> None:
    """Found by the stress test: a cancellation that arrived while BEGIN
    IMMEDIATE ran left the transaction open after the lock was released."""
    reached = asyncio.Event()
    original = db._submit

    def watch(mode, fn, args, kwargs, *, raw=False):
        future = original(mode, fn, args, kwargs, raw=raw)
        name = getattr(getattr(fn, "func", fn), "__name__", "")
        if name == step:
            reached.set()
        return future

    db._submit = watch

    async def holder() -> None:
        async with transaction(db):
            async with transaction(db):
                await db.execute("INSERT INTO t (v) VALUES ('never')")

    task = asyncio.create_task(holder())
    await reached.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    db._submit = original
    assert not db.in_transaction and not db.coordinator.locked()
    async with transaction(db):
        await db.execute("INSERT INTO t (v) VALUES ('next')")
    assert await _values(db) == ["next"]


async def test_two_transactions_never_interleave(db) -> None:
    order: list[str] = []
    first_in = asyncio.Event()
    release = asyncio.Event()

    async def first() -> None:
        async with transaction(db):
            order.append("first begins")
            first_in.set()
            await release.wait()
            await db.execute("INSERT INTO t (v) VALUES ('first')")
            order.append("first ends")

    async def second() -> None:
        async with transaction(db):
            order.append("second begins")
            await db.execute("INSERT INTO t (v) VALUES ('second')")

    one = asyncio.create_task(first())
    await first_in.wait()
    two = asyncio.create_task(second())
    await asyncio.sleep(0.05)
    release.set()
    await asyncio.gather(one, two)
    assert order == ["first begins", "first ends", "second begins"]


async def test_a_failing_transaction_does_not_roll_back_another_transactions_work(db) -> None:
    async with transaction(db):
        await db.execute("INSERT INTO t (v) VALUES ('kept')")
    with pytest.raises(RuntimeError):
        async with transaction(db):
            raise RuntimeError
    assert await _values(db) == ["kept"]


# ---------------------------------------------------------------------------
# Reentrancy: nested blocks join as savepoints
# ---------------------------------------------------------------------------


async def test_a_nested_transaction_joins_the_outer_one(db) -> None:
    async with transaction(db) as outer:
        async with transaction(db) as inner:
            assert inner is outer and inner.depth == 2
            await db.execute("INSERT INTO t (v) VALUES ('inner')")
        await db.execute("INSERT INTO t (v) VALUES ('outer')")
    assert await _values(db) == ["inner", "outer"]


async def test_a_failed_nested_block_rolls_back_only_itself_and_its_callbacks(db) -> None:
    announced: list[str] = []
    async with transaction(db) as tx:
        await db.execute("INSERT INTO t (v) VALUES ('kept')")
        tx.after_commit(lambda: announced.append("kept"))
        with pytest.raises(ValueError):
            async with transaction(db):
                await db.execute("INSERT INTO t (v) VALUES ('dropped')")
                tx.after_commit(lambda: announced.append("dropped"))
                raise ValueError
    assert await _values(db) == ["kept"]
    assert announced == ["kept"]


async def test_after_commit_callbacks_run_once_in_order_and_never_on_rollback(db) -> None:
    announced: list[int] = []
    async with transaction(db) as tx:
        for n in range(3):
            tx.after_commit(lambda n=n: announced.append(n))
    with pytest.raises(RuntimeError):
        async with transaction(db) as tx:
            tx.after_commit(lambda: announced.append(99))
            raise RuntimeError
    assert announced == [0, 1, 2]


async def test_a_callback_that_raises_does_not_keep_the_lock(db) -> None:
    class Crash(BaseException):
        pass

    def crash() -> None:
        raise Crash

    with pytest.raises(Crash):
        async with transaction(db) as tx:
            await db.execute("INSERT INTO t (v) VALUES ('committed')")
            tx.after_commit(crash)
    assert not db.coordinator.locked()
    async with transaction(db):
        await db.execute("INSERT INTO t (v) VALUES ('next')")
    assert await _values(db) == ["committed", "next"]


async def test_foreign_keys_off_refuses_a_new_violation(db) -> None:
    async with transaction(db):
        await db.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
        await db.execute(
            "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id))"
        )
        await db.execute("INSERT INTO parent (id) VALUES (1)")
        await db.execute("INSERT INTO child (parent_id) VALUES (1)")
    with pytest.raises(Exception, match="foreign key check failed"):
        async with transaction(db, foreign_keys=False):
            await db.execute("DELETE FROM parent")
    cursor = await db.execute("SELECT COUNT(*) FROM parent")
    assert (await cursor.fetchone())[0] == 1
    cursor = await db.execute("PRAGMA foreign_keys")
    assert (await cursor.fetchone())[0] == 1
    with pytest.raises(TransactionControlError):
        async with transaction(db):
            async with transaction(db, foreign_keys=False):
                pass


async def test_before_begin_runs_with_the_lock_and_no_transaction(db) -> None:
    seen: list[tuple[bool, bool]] = []

    async def snapshot() -> None:
        seen.append((db.coordinator.locked(), db.in_transaction))

    async with transaction(db, before_begin=snapshot):
        await db.execute("INSERT INTO t (v) VALUES ('a')")
    assert seen == [(True, False)]


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


async def test_the_production_connection_is_guarded(tmp_path, production_guard) -> None:
    """``open_db`` gives the sensor a coordinated connection whose guard is
    on: no direct commit or rollback, no raw transaction control, and no
    write outside a write transaction, from anyone."""
    db = await open_db(tmp_path / "squirrelops.db")
    try:
        assert isinstance(db, CoordinatedConnection)
        assert coordinator_for(db) is db.coordinator
        assert db.isolation_level is None
        cursor = await db.execute("PRAGMA foreign_keys")
        assert (await cursor.fetchone())[0] == 1
        async with transaction(db):
            await db.execute("CREATE TABLE t (v TEXT)")
        with pytest.raises(WriteOutsideTransactionError):
            await db.execute("INSERT INTO t (v) VALUES ('stray')")
        with pytest.raises(WriteOutsideTransactionError):
            await db.executemany("INSERT INTO t (v) VALUES (?)", [("a",), ("b",)])
        for statement in ("BEGIN", "BEGIN IMMEDIATE", "COMMIT", "ROLLBACK", "SAVEPOINT x"):
            with pytest.raises(TransactionControlError):
                await db.execute(statement)
        with pytest.raises(TransactionControlError):
            await db.commit()
        with pytest.raises(TransactionControlError):
            await db.rollback()
        with pytest.raises((TransactionControlError, Exception)):
            await db.execute("PRAGMA query_only = 0")
        with pytest.raises(TransactionControlError):
            async with transaction(db):
                await db.executescript("INSERT INTO t (v) VALUES ('script');")
        cursor = await db.execute("SELECT COUNT(*) FROM t")
        assert (await cursor.fetchone())[0] == 0
    finally:
        await db.close()


async def test_a_non_holder_cannot_write_into_an_open_transaction(db) -> None:
    holding = asyncio.Event()
    release = asyncio.Event()

    async def holder() -> None:
        async with transaction(db):
            await db.execute("INSERT INTO t (v) VALUES ('holder')")
            holding.set()
            await release.wait()

    async def intruder() -> None:
        await db.execute("INSERT INTO t (v) VALUES ('intruder')")

    task = asyncio.create_task(holder())
    await holding.wait()
    # A task of its own, not the holder's: as any other coroutine would be.
    other = asyncio.create_task(intruder(), context=contextvars.Context())
    with pytest.raises(WriteOutsideTransactionError):
        await other
    release.set()
    await task
    assert await _values(db) == ["holder"]


async def test_reads_outside_a_transaction_are_allowed(db, production_guard) -> None:
    assert await _values(db) == []


async def test_a_sensor_write_outside_a_transaction_raises_in_test_mode(db) -> None:
    """Test fixtures may seed directly; sensor code may not, even in tests."""
    from squirrelops_home_sensor.db import queries

    await db.execute("INSERT INTO t (v) VALUES ('seeded by the test')")
    with pytest.raises(WriteOutsideTransactionError):
        await queries._fetchone(db, "INSERT INTO t (v) VALUES ('sensor') RETURNING id")


async def test_a_task_started_inside_a_transaction_is_part_of_it(db) -> None:
    async with transaction(db):
        child = asyncio.create_task(db.execute("INSERT INTO t (v) VALUES ('child')"))
        await child
    assert await _values(db) == ["child"]


async def test_require_no_transaction_refuses_slow_work_inside_one(db) -> None:
    async with transaction(db):
        with pytest.raises(TransactionControlError):
            db.coordinator.require_no_transaction("a network send")
    db.coordinator.require_no_transaction("a network send")


async def test_coordinator_for_refuses_an_unguarded_connection() -> None:
    import aiosqlite

    raw = await aiosqlite.connect(":memory:")
    try:
        with pytest.raises(TypeError):
            coordinator_for(raw)
    finally:
        await raw.close()


# ---------------------------------------------------------------------------
# Long transactions
# ---------------------------------------------------------------------------


async def test_a_long_transaction_is_reported_while_it_is_held(caplog) -> None:
    db = await connect_database(":memory:", long_hold_seconds=0.05)
    try:
        with caplog.at_level(logging.WARNING, logger="squirrelops_home_sensor.db.coordinator"):
            async with transaction(db, label="slow writer"):
                await asyncio.sleep(0.2)
        assert [hold.label for hold in db.coordinator.long_holds] == ["slow writer"]
        assert db.coordinator.long_holds[0].seconds >= 0.2
        assert db.coordinator.long_holds[0].stack
        assert "slow writer has held the coordinator" in caplog.text
        db.coordinator.long_holds.clear()
        async with transaction(db, label="quick writer"):
            pass
        assert db.coordinator.long_holds == []
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# No transaction control outside the coordinator, anywhere in the sensor
# ---------------------------------------------------------------------------


def test_no_sensor_module_commits_or_rolls_back_a_connection() -> None:
    """Every ``commit()`` and ``rollback()`` in the sensor's source is the
    coordinator's. (Each call takes no arguments; ``Connection.backup``'s
    target and similar have none in the sensor.)"""
    offenders: list[str] = []
    for path in SENSOR_SRC.rglob("*.py"):
        if path.name == "coordinator.py":
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("commit", "rollback")
                and not node.args
            ):
                offenders.append(f"{path.relative_to(SENSOR_SRC)}:{node.lineno}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("execute", "executemany", "executescript")
                and node.args
            ):
                sql = node.args[0]
                text = (
                    sql.value if isinstance(sql, ast.Constant) and isinstance(sql.value, str)
                    else "".join(
                        part.value for part in getattr(sql, "values", [])
                        if isinstance(part, ast.Constant) and isinstance(part.value, str)
                    )
                )
                if _TRANSACTION_SQL.match(text):
                    offenders.append(f"{path.relative_to(SENSOR_SRC)}:{node.lineno} {text}")
    assert offenders == []


def test_split_statements_keeps_trigger_bodies_whole() -> None:
    script = """
        CREATE TABLE a (x);
        CREATE TRIGGER tr AFTER INSERT ON a BEGIN
            UPDATE a SET x = 1; UPDATE a SET x = 2;
        END;
        INSERT INTO a VALUES (';');
    """
    statements = list(split_statements(script))
    assert len(statements) == 3
    assert statements[1].rstrip().endswith("END;")
