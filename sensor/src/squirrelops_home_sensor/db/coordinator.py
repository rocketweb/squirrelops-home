"""One owner for every write transaction on the sensor's shared connection.

The sensor keeps one SQLite connection for the life of the process and shares
it between the API handlers, the alert recorders, the alert outbox, the scan
loop, device management, retention, and the rest. SQLite transactions belong
to a connection, not to a coroutine, so on a shared connection any
coroutine's ``commit()`` used to commit whatever every other coroutine had
pending, any ``rollback()`` discarded the others' work, and a cancellation
between two statements left half a write for the next committer.

``WriteCoordinator`` makes every write transaction on the connection
exclusive and whole:

``async with coordinator.transaction() as tx:``
    Waits for the coordinator's lock, begins the transaction with
    ``BEGIN IMMEDIATE`` (so SQLite's write lock is taken up front, never in
    the middle), and yields. A clean exit commits; any exception, a
    cancellation included, rolls back. The commit or rollback always runs
    to completion: a cancellation that arrives meanwhile is delivered after
    it, so a cancelled task never leaves its transaction open for the next
    holder. Callbacks registered with ``tx.after_commit`` run, in order,
    once the commit has succeeded and before the lock is released (the
    event bus announces staged events this way, in sequence order).

Reentrancy
    A ``transaction()`` opened by code already inside one (the same task, or
    a task it started inside the transaction) joins it as a SAVEPOINT. The
    nested block commits with the outer transaction; an exception that leaves
    the nested block rolls back only the nested block's writes and drops the
    callbacks it registered, and the outer code decides what happens next.
    So a helper that writes can always open ``transaction()`` itself: called
    on its own it is atomic, called from a larger transaction it is part of
    it. ``foreign_keys=False`` (a schema rebuild) is refused when nested.

Who may write
    Only the holder. ``CoordinatedConnection`` wraps the shared connection:

    - ``commit()`` and ``rollback()`` raise ``TransactionControlError``;
      transaction control belongs to the coordinator. So do raw ``BEGIN``,
      ``COMMIT``, ``ROLLBACK``, ``SAVEPOINT`` and ``RELEASE`` statements, and
      ``executescript`` inside a transaction (it would commit first).
    - Every statement from code that does not hold the transaction runs with
      ``PRAGMA query_only`` on, so a write from outside the coordinator
      raises ``WriteOutsideTransactionError`` instead of joining (and
      later being committed or discarded with) someone else's transaction.
    - Reads outside a transaction are allowed and see only committed data
      (below); a read that must be consistent with a write belongs inside
      the transaction.

    Test fixtures may seed rows with direct statements while no transaction
    is open (``set_test_mode``). Sensor code never may: a statement with any
    sensor frame on its stack is held to the production rule.

Committed reads
    The database runs in WAL journal mode (set when the connection opens;
    the mode is stored in the file). A statement from code that does not
    hold the open transaction never runs on the shared connection while a
    transaction could be open on it: ``execute`` and ``execute_fetchall``
    send it to a small pool of read-only connections to the same file
    (``READ_POOL_SIZE``), where it reads the last committed snapshot, never
    a writer's uncommitted rows. The read runs to completion on the reader's
    thread and its rows are returned whole (``CommittedCursor``), so no
    statement stays open between awaits and pins an old snapshot. The
    holder's statements, and every write, stay on the shared connection.

    A private in-memory database (tests) cannot be opened twice. Its
    committed reads wait until no transaction is open and then run whole on
    the shared connection, before any later ``BEGIN``: the same guarantee,
    serialized.

    SQLite reuses an AUTOINCREMENT id or event sequence whose transaction
    rolled back (the ``sqlite_sequence`` update rolls back with it), so an
    id read from an uncommitted transaction could later name a different,
    committed row. Committed reads are what keep every id the app sees one
    that was committed, and V26 keeps a committed id from being reused.

Lock order
    There is one lock: the coordinator's. The event bus's ordering lock is
    the coordinator (an event is written in the transaction that holds it
    and announced after the commit, before the lock is released), and Clear
    History and retention run on the shared connection inside a coordinator
    transaction. SQLite's write lock is taken only by ``BEGIN IMMEDIATE``
    after the coordinator's lock, so the order is always coordinator, then
    SQLite. A writer that ever needs its own connection to the same database
    must hold ``coordinator.transaction()`` before it begins: then no
    shared-connection writer can hold SQLite's write lock while waiting for
    anything the other connection holds.

Short transactions
    Never send on the network, sleep, or wait on another task inside a
    transaction: every other writer waits for it. A transaction held longer
    than ``long_hold_seconds`` is logged with the holder's stack while it is
    still held, and recorded in ``coordinator.long_holds``.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import enum
import logging
import sqlite3
import sys
import time
import traceback
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

import aiosqlite
from aiosqlite.context import contextmanager as _aiosqlite_result

logger = logging.getLogger(__name__)

# Default for how long a transaction may hold the coordinator before it is
# reported. Sensor transactions are a handful of statements.
DEFAULT_LONG_HOLD_SECONDS = 2.0
# How long SQLite waits for another connection's lock (an external backup
# reader, say) before a statement fails.
BUSY_TIMEOUT_MS = 10_000
# Read-only connections that serve reads from outside the write transaction.
READ_POOL_SIZE = 3

# Transaction-control statements are issued only by the coordinator, with
# text no other code uses. SQLite authorizes a statement when it is prepared
# and Python caches prepared statements by their text, so this text is the
# only transaction control that can ever be prepared successfully.
_TAG = "/* write coordinator */"
_BEGIN = f"BEGIN IMMEDIATE {_TAG}"
_COMMIT = f"COMMIT {_TAG}"
_ROLLBACK = f"ROLLBACK {_TAG}"

_SENSOR_MODULE_PREFIXES = ("squirrelops_home_sensor", "clownpeanuts")


class TransactionControlError(RuntimeError):
    """Transaction control attempted outside the write coordinator."""


class WriteOutsideTransactionError(sqlite3.OperationalError):
    """A write statement from code that does not hold the write transaction."""


class _Mode(enum.Enum):
    """Who issued a statement, decided on the event loop when it is queued."""

    COORDINATOR = "coordinator"  # the coordinator's own control statements
    HOLDER = "holder"  # code inside the open transaction
    OUTSIDE = "outside"  # anyone else: reads only
    TEST_SEED = "test seed"  # a test fixture while nothing is open
    TEST_READ = "test read"  # a test fixture while a transaction is open


_WRITABLE = (_Mode.COORDINATOR, _Mode.HOLDER, _Mode.TEST_SEED)

_test_mode = False


def set_test_mode(enabled: bool) -> None:
    """Let test code seed rows with direct statements while nothing is open.

    Called by the test suite's conftest. A statement is test code's when no
    frame of the sensor's own packages is on its stack. Production never
    calls this.
    """
    global _test_mode
    _test_mode = enabled


def _sensor_on_stack() -> bool:
    frame = sys._getframe(2)
    while frame is not None:
        name = frame.f_globals.get("__name__", "")
        if name.startswith(_SENSOR_MODULE_PREFIXES) and name != __name__:
            return True
        frame = frame.f_back  # type: ignore[assignment]
    return False


def _caller_label() -> str:
    """The sensor function that opened a transaction, for logs."""
    frame = sys._getframe(2)
    while frame is not None:
        name = frame.f_globals.get("__name__", "")
        if (
            name.startswith(_SENSOR_MODULE_PREFIXES)
            and name not in (__name__, "squirrelops_home_sensor.events.bus")
            and frame.f_code.co_name not in ("__aenter__", "_transaction")
        ):
            return f"{name.rsplit('.', 1)[-1]}.{frame.f_code.co_qualname}"
        frame = frame.f_back  # type: ignore[assignment]
    return "transaction"


class TransactionObserver:
    """Watches the coordinator's transactions (tests drive interleavings
    with it). Every hook is a no-op here; override what you need."""

    async def waiting(self, label: str) -> None:
        """A transaction is about to wait for the lock. May await."""

    async def acquired(self, label: str) -> None:
        """The lock is held and the transaction has not begun: reads here see
        exactly the committed state the transaction starts from."""

    def entered(self, transaction: Transaction) -> None:
        """A transaction holds the lock and has begun."""

    def exited(self, transaction: Transaction, committed: bool) -> None:
        """A transaction committed or rolled back and is about to release."""


@dataclass
class LongHold:
    label: str
    seconds: float
    stack: str


@dataclass(eq=False)
class Transaction:
    """The open write transaction. Use ``db`` for every statement in it."""

    coordinator: WriteCoordinator
    label: str
    started: float
    _callbacks: list[Callable[[], None]] = field(default_factory=list)
    _savepoints: list[str] = field(default_factory=list)
    _task: asyncio.Task[Any] | None = None

    @property
    def db(self) -> CoordinatedConnection:
        return self.coordinator.connection

    def after_commit(self, callback: Callable[[], None]) -> None:
        """Run ``callback`` once this transaction has committed.

        Callbacks run in registration order, synchronously, before the lock
        is released, so two transactions' callbacks never interleave. One
        registered in a nested block that rolls back is dropped with it. A
        callback's exception is logged, never raised: the data is committed.
        """
        self._callbacks.append(callback)

    @property
    def depth(self) -> int:
        """1 in the outermost block, plus one per nested block."""
        return 1 + len(self._savepoints)


# The transaction the current context holds. Set when a transaction begins,
# inherited by tasks started inside it, and meaningful only while it is the
# coordinator's active transaction.
_HOLDING: contextvars.ContextVar[Transaction | None] = contextvars.ContextVar(
    "squirrelops_write_transaction", default=None
)


class WriteCoordinator:
    """Owns the write transactions of one ``CoordinatedConnection``."""

    def __init__(
        self,
        connection: CoordinatedConnection,
        *,
        long_hold_seconds: float = DEFAULT_LONG_HOLD_SECONDS,
    ) -> None:
        self.connection = connection
        self.long_hold_seconds = long_hold_seconds
        self.long_holds: list[LongHold] = []
        self.observers: list[TransactionObserver] = []
        self._lock = asyncio.Lock()
        self._active: Transaction | None = None
        self._idle = asyncio.Event()
        self._idle.set()
        self._savepoint_counter = 0

    # -- state -------------------------------------------------------------

    @property
    def active(self) -> Transaction | None:
        """The open transaction, whoever holds it."""
        return self._active

    def locked(self) -> bool:
        return self._lock.locked()

    def current(self) -> Transaction | None:
        """The open transaction if the current context holds it, else None."""
        held = _HOLDING.get()
        if held is not None and held is self._active:
            return held
        return None

    def holds(self) -> bool:
        """Whether the current context holds the open transaction."""
        return self.current() is not None

    def _set_active(self, transaction: Transaction | None) -> None:
        self._active = transaction
        if transaction is None:
            self._idle.set()
        else:
            self._idle.clear()

    async def _wait_until_idle(self) -> None:
        """Return once no transaction is open. The caller must queue its
        statement before it next awaits: then it runs before any later
        ``BEGIN``, which is queued behind it."""
        while self._active is not None:
            await self._idle.wait()

    def require_no_transaction(self, what: str) -> None:
        """Refuse slow work (a network send, a sleep) inside a transaction."""
        if self.holds():
            active = self._active
            raise TransactionControlError(
                f"{what} inside the write transaction opened by "
                f"{active.label if active else '?'}: every writer would wait for it"
            )

    def _mode(self) -> _Mode:
        active = self._active
        if active is not None and _HOLDING.get() is active:
            return _Mode.HOLDER
        if _test_mode and not _sensor_on_stack():
            if active is None and not self._lock.locked():
                return _Mode.TEST_SEED
            return _Mode.TEST_READ
        return _Mode.OUTSIDE

    # -- transactions ------------------------------------------------------

    @asynccontextmanager
    async def transaction(
        self,
        *,
        label: str | None = None,
        foreign_keys: bool = True,
        before_begin: Callable[[], Awaitable[None]] | None = None,
    ) -> AsyncIterator[Transaction]:
        """One write transaction, or a nested block of the open one.

        ``before_begin`` runs once the coordinator's lock is held and before
        the transaction begins, so it sees the database exactly as the
        transaction will start from, and nothing else on the connection can
        write meanwhile. It may only read. Clear History takes its backup
        there: SQLite cannot back up a connection while that connection
        holds a write transaction.

        ``foreign_keys=False`` turns foreign key enforcement off for this
        transaction (a schema rebuild that drops a parent table) and back on
        after it. Before committing it runs ``PRAGMA foreign_key_check`` and
        rolls back if the transaction left a violation that was not there
        when it began.
        """
        current = self.current()
        if current is not None:
            if not foreign_keys or before_begin is not None:
                raise TransactionControlError(
                    "foreign_keys=False and before_begin need their own "
                    "transaction, not a nested one"
                )
            async with self._nested(current) as nested:
                yield nested
            return

        name = label or _caller_label()
        for observer in list(self.observers):
            await observer.waiting(name)
        waited_from = time.monotonic()
        await self._lock.acquire()
        try:
            for observer in list(self.observers):
                await observer.acquired(name)
            if before_begin is not None:
                await before_begin()
        except BaseException:
            self._lock.release()
            raise
        transaction = Transaction(self, name, time.monotonic(), _task=asyncio.current_task())
        self._set_active(transaction)
        token = _HOLDING.set(transaction)
        committed = False
        cancelled = False
        timer: asyncio.TimerHandle | None = None
        try:
            waited = transaction.started - waited_from
            if waited > self.long_hold_seconds:
                logger.warning(
                    "Write transaction %s waited %.1fs for the coordinator", name, waited
                )
            if not foreign_keys:
                await self._control(partial(_set_foreign_keys, False))
            # From BEGIN on, any failure or cancellation (one that arrives
            # while BEGIN itself runs included) rolls back before the lock
            # is released, so no transaction outlives its holder.
            closed = False
            try:
                await self._control(_begin)
                baseline: set[tuple[Any, ...]] = set()
                if not foreign_keys:
                    baseline = set(await self._control(_foreign_key_violations))
                timer = asyncio.get_running_loop().call_later(
                    self.long_hold_seconds, self._report_long_hold, transaction
                )
                for observer in list(self.observers):
                    observer.entered(transaction)
                try:
                    yield transaction
                except BaseException as exc:
                    closed = True
                    await self._close_after(_rollback, exc)
                    raise
                if not foreign_keys:
                    violations = [
                        v for v in await self._control(_foreign_key_violations)
                        if v not in baseline
                    ]
                    if violations:
                        raise sqlite3.IntegrityError(
                            f"foreign key check failed: {violations[:5]!r}"
                        )
                try:
                    _, cancelled = await self._complete(_commit)
                except BaseException as exc:
                    closed = True
                    await self._close_after(_rollback, exc)
                    raise
            except BaseException as exc:
                if not closed:
                    await self._close_after(_rollback, exc)
                raise
            committed = True
        finally:
            try:
                if timer is not None:
                    timer.cancel()
                held = time.monotonic() - transaction.started
                if held > self.long_hold_seconds:
                    self._record_long_hold(transaction, held, "")
                if not foreign_keys:
                    # Outside any transaction again, so the pragma takes effect.
                    try:
                        _, late = await self._complete(partial(_set_foreign_keys, True))
                        cancelled = cancelled or late
                    except Exception:
                        logger.exception("Could not turn foreign keys back on")
                for observer in list(self.observers):
                    try:
                        observer.exited(transaction, committed)
                    except Exception:
                        logger.exception("Transaction observer failed")
            finally:
                _HOLDING.reset(token)
                self._set_active(None)
                try:
                    if committed:
                        self._run_callbacks(transaction)
                finally:
                    # Whatever a callback raises, the next writer may go.
                    self._lock.release()
        if cancelled:
            # Committed, and announced: now let the cancellation through.
            raise asyncio.CancelledError

    @asynccontextmanager
    async def _nested(self, transaction: Transaction) -> AsyncIterator[Transaction]:
        self._savepoint_counter += 1
        name = f"wc_{self._savepoint_counter}"
        try:
            await self._control(partial(_savepoint, "SAVEPOINT", name))
        except BaseException as exc:
            # A cancellation can arrive while the SAVEPOINT runs: undo it.
            await self._close_after(partial(_rollback_savepoint, name), exc)
            raise
        transaction._savepoints.append(name)
        mark = len(transaction._callbacks)
        try:
            yield transaction
        except BaseException as exc:
            self._pop_savepoint(transaction, name)
            del transaction._callbacks[mark:]
            await self._close_after(partial(_rollback_savepoint, name), exc)
            raise
        self._pop_savepoint(transaction, name)
        await self._control(partial(_savepoint, "RELEASE", name))

    @staticmethod
    def _pop_savepoint(transaction: Transaction, name: str) -> None:
        if not transaction._savepoints or transaction._savepoints[-1] != name:
            raise TransactionControlError(
                f"nested transactions of {transaction.label} closed out of order: "
                "two tasks opened nested blocks of one transaction at once"
            )
        transaction._savepoints.pop()

    def _run_callbacks(self, transaction: Transaction) -> None:
        callbacks, transaction._callbacks = transaction._callbacks, []
        for callback in callbacks:
            try:
                callback()
            except Exception:
                logger.exception("After-commit callback of %s failed", transaction.label)

    # -- statements on the connection thread ---------------------------------

    async def _control(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        """Run a control step; a cancellation still waits for it to finish."""
        result, cancelled = await self._complete(fn)
        if cancelled:
            raise asyncio.CancelledError
        return result

    async def _close_after(
        self, fn: Callable[[sqlite3.Connection], Any], error: BaseException
    ) -> None:
        """Roll back after ``error``, to completion. The caller re-raises
        ``error``; a rollback failure is logged, and a cancellation that
        arrives meanwhile is raised in its place unless ``error`` is one."""
        try:
            _, cancelled = await self._complete(fn)
        except Exception:
            logger.exception("Could not roll back a write transaction cleanly")
            return
        if cancelled and not isinstance(error, asyncio.CancelledError):
            raise asyncio.CancelledError from error

    async def _complete(
        self, fn: Callable[[sqlite3.Connection], Any]
    ) -> tuple[Any, bool]:
        """Run ``fn`` on the connection thread and wait for it whatever
        cancellation arrives. Returns its result and whether the task was
        cancelled meanwhile; raises its exception."""
        future = self.connection._submit(_Mode.COORDINATOR, fn, (), {}, raw=True)
        cancelled = False
        while True:
            try:
                await asyncio.shield(future)
                break
            except asyncio.CancelledError:
                cancelled = True
                if future.done():
                    break
            except Exception:
                break
        return future.result(), cancelled

    # -- long holds ----------------------------------------------------------

    def _report_long_hold(self, transaction: Transaction) -> None:
        if self._active is not transaction:
            return
        stack = ""
        task = transaction._task
        if task is not None and not task.done():
            frames = task.get_stack(limit=12)
            stack = "".join(
                traceback.format_list(
                    [(f.f_code.co_filename, f.f_lineno, f.f_code.co_name, None) for f in frames]
                )
            )
        held = time.monotonic() - transaction.started
        logger.warning(
            "Write transaction %s has held the coordinator for %.1fs; every other "
            "writer is waiting. Holder is at:\n%s",
            transaction.label,
            held,
            stack,
        )
        self._record_long_hold(transaction, held, stack)

    def _record_long_hold(self, transaction: Transaction, held: float, stack: str) -> None:
        for entry in self.long_holds:
            if entry.label == transaction.label and entry.seconds <= held and not stack:
                entry.seconds = held
                return
        self.long_holds.append(LongHold(transaction.label, held, stack))


# -- control steps, run on the connection's thread ---------------------------


def _begin(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        # Nothing but the coordinator can open one, so this is a bug in the
        # coordinator or a connection used before it was wrapped.
        raise TransactionControlError("the shared connection already has a transaction open")
    conn.execute(_BEGIN)


def _commit(conn: sqlite3.Connection) -> None:
    conn.execute(_COMMIT)


def _rollback(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        conn.execute(_ROLLBACK)


def _savepoint(verb: str, name: str, conn: sqlite3.Connection) -> None:
    conn.execute(f"{verb} {name} {_TAG}")


def _rollback_savepoint(name: str, conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        conn.execute(f"ROLLBACK TO {name} {_TAG}")
        conn.execute(f"RELEASE {name} {_TAG}")


def _set_foreign_keys(enabled: bool, conn: sqlite3.Connection) -> None:
    conn.execute(f"PRAGMA foreign_keys = {'ON' if enabled else 'OFF'} {_TAG}")


def _foreign_key_violations(conn: sqlite3.Connection) -> list[tuple[Any, ...]]:
    return [tuple(row) for row in conn.execute("PRAGMA foreign_key_check").fetchall()]


# -- the guarded connection -----------------------------------------------------


_FALSE_VALUES = {"0", "off", "false", "no"}

_WRITE_REFUSED = (
    "write outside a write transaction: open "
    "coordinator.transaction() (or EventBus.transaction()) for it"
)
_CONTROL_REFUSED = (
    "transaction control belongs to the write coordinator: use "
    "coordinator.transaction(), never BEGIN, COMMIT, ROLLBACK, "
    "SAVEPOINT or executescript inside a transaction"
)


def _translate(exc: sqlite3.DatabaseError, read_only: bool) -> BaseException | None:
    """The guard's own error for a statement SQLite refused, if it is one."""
    if (
        read_only
        and isinstance(exc, sqlite3.OperationalError)
        and getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_READONLY
    ):
        return WriteOutsideTransactionError(_WRITE_REFUSED)
    if str(exc) == "not authorized":
        return TransactionControlError(_CONTROL_REFUSED)
    return None


_ReadResult = tuple[list[Any], Any, int, "int | None"]


def _read_rows(
    conn: sqlite3.Connection, sql: str, parameters: Any, row_factory: Any
) -> _ReadResult:
    """Run one read to completion on the connection's thread.

    Every row is fetched and the statement closed before returning, so the
    read's snapshot ends here and nothing is left open between awaits.
    """
    conn.row_factory = row_factory
    cursor = conn.execute(sql, parameters)
    try:
        return cursor.fetchall(), cursor.description, cursor.rowcount, cursor.lastrowid
    finally:
        cursor.close()


def _committed_read(sql: str, parameters: Any) -> None:
    """Marks a committed read queued through ``CoordinatedConnection._execute``.

    Never called: ``_execute`` sends a call naming it to the read path, so a
    test hook on ``_execute`` sees committed reads as it sees every other
    statement.
    """
    raise AssertionError("committed reads are dispatched, not called")


class CommittedCursor(aiosqlite.Cursor):
    """The rows of one committed read, already fetched in full.

    Behaves as an ``aiosqlite.Cursor`` for reading. It cannot run another
    statement: use the connection's ``execute``.
    """

    def __init__(self, result: _ReadResult, iter_chunk_size: int) -> None:
        # The base class wraps a live sqlite3 cursor; this one has none.
        self.iter_chunk_size = iter_chunk_size
        self._rows, self._description, self._rowcount, self._lastrowid = result
        self._position = 0

    async def execute(self, sql: str, parameters: Iterable[Any] | None = None) -> Any:
        raise sqlite3.ProgrammingError("a committed read's cursor cannot run a statement")

    async def executemany(self, sql: str, parameters: Iterable[Iterable[Any]]) -> Any:
        raise sqlite3.ProgrammingError("a committed read's cursor cannot run a statement")

    async def executescript(self, sql_script: str) -> Any:
        raise sqlite3.ProgrammingError("a committed read's cursor cannot run a statement")

    async def fetchone(self) -> Any:
        if self._position >= len(self._rows):
            return None
        row = self._rows[self._position]
        self._position += 1
        return row

    async def fetchmany(self, size: int | None = None) -> list[Any]:
        count = 1 if size is None else max(size, 0)
        rows = self._rows[self._position : self._position + count]
        self._position += len(rows)
        return rows

    async def fetchall(self) -> list[Any]:
        rows = self._rows[self._position :]
        self._position = len(self._rows)
        return rows

    async def close(self) -> None:
        self._position = len(self._rows)

    @property
    def rowcount(self) -> int:
        return self._rowcount

    @property
    def lastrowid(self) -> int | None:
        return self._lastrowid

    @property
    def arraysize(self) -> int:
        return 1

    @arraysize.setter
    def arraysize(self, value: int) -> None:
        raise sqlite3.NotSupportedError("a committed read's rows are already fetched")

    @property
    def description(self) -> Any:
        return self._description

    @property
    def row_factory(self) -> Any:
        return None

    @row_factory.setter
    def row_factory(self, factory: Any) -> None:
        raise sqlite3.NotSupportedError("a committed read's rows are already built")

    @property
    def connection(self) -> Any:
        raise sqlite3.NotSupportedError("a committed read has no open connection")


def _configure_reader(conn: sqlite3.Connection) -> None:
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA query_only = 1")
    conn.set_authorizer(_authorize_reader)


def _authorize_reader(
    action: int,
    arg1: str | None,
    arg2: str | None,
    db_name: str | None,
    trigger: str | None,
) -> int:
    """A reader runs single statements: no transaction control, no way out
    of ``query_only``, and no other database attached."""
    if action in (
        sqlite3.SQLITE_TRANSACTION,
        sqlite3.SQLITE_SAVEPOINT,
        sqlite3.SQLITE_ATTACH,
        sqlite3.SQLITE_DETACH,
    ):
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_PRAGMA and arg2 is not None:
        if (arg1 or "").lower() in ("query_only", "journal_mode", "foreign_keys"):
            return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _reader_read(
    conn: sqlite3.Connection, sql: str, parameters: Any, row_factory: Any
) -> _ReadResult:
    try:
        return _read_rows(conn, sql, parameters, row_factory)
    except sqlite3.DatabaseError as exc:
        translated = _translate(exc, read_only=True)
        if translated is not None:
            raise translated from exc
        raise


class ReadPool:
    """Read-only connections to the shared connection's database file.

    Each is an ``aiosqlite`` connection with its own thread, in autocommit
    mode with ``query_only`` on. A read goes to the connection with the
    fewest reads queued. In WAL mode a reader never waits for the writer and
    never sees its uncommitted pages.
    """

    def __init__(self, connector: Callable[[], sqlite3.Connection], size: int) -> None:
        self._connector = connector
        self._size = size
        self._readers: list[aiosqlite.Connection] = []
        self._queued: list[int] = []

    async def open(self) -> None:
        try:
            for _ in range(self._size):
                reader = aiosqlite.Connection(self._connector, 64)
                self._readers.append(reader)
                self._queued.append(0)
                await reader
                await reader._execute(_configure_reader, reader._conn)
        except BaseException:
            await self.close()
            raise

    async def read(self, sql: str, parameters: Any, row_factory: Any) -> _ReadResult:
        if not self._readers:
            raise ValueError("Connection closed")
        index = min(range(len(self._readers)), key=self._queued.__getitem__)
        reader = self._readers[index]
        self._queued[index] += 1
        try:
            return await reader._execute(
                _reader_read, reader._conn, sql, parameters, row_factory
            )
        finally:
            self._queued[index] -= 1

    async def close(self) -> None:
        readers, self._readers, self._queued = self._readers, [], []
        for reader in readers:
            try:
                await reader.close()
            except Exception:
                logger.exception("Could not close a database reader")


class CoordinatedConnection(aiosqlite.Connection):
    """The sensor's shared aiosqlite connection, guarded by its coordinator.

    Open it with ``connect_database``. It runs in autocommit mode: SQLite
    transactions exist only between the coordinator's ``BEGIN IMMEDIATE``
    and its ``COMMIT`` or ``ROLLBACK``. Reads from outside the open
    transaction go to its ``ReadPool`` and see only committed data.
    """

    def __init__(
        self,
        connector: Callable[[], sqlite3.Connection],
        iter_chunk_size: int,
        *,
        long_hold_seconds: float = DEFAULT_LONG_HOLD_SECONDS,
        read_pool_size: int = READ_POOL_SIZE,
    ) -> None:
        super().__init__(connector, iter_chunk_size)
        self.coordinator = WriteCoordinator(self, long_hold_seconds=long_hold_seconds)
        self._read_pool_size = read_pool_size
        self._read_pool: ReadPool | None = None
        # Connection-thread state.
        self._thread_mode = _Mode.COORDINATOR
        self._query_only: bool | None = None

    @property
    def committed_reads(self) -> str:
        """How reads from outside the write transaction are served:
        ``"reader pool"`` (WAL, separate connections) or ``"serialized"``
        (a private in-memory database: on this connection, between
        transactions)."""
        return "reader pool" if self._read_pool is not None else "serialized"

    async def _connect(self) -> CoordinatedConnection:
        await super()._connect()
        try:
            journal_mode = await self._submit(
                _Mode.COORDINATOR, _configure, (self,), {}, raw=True
            )
            if journal_mode == "wal" and self._read_pool_size > 0:
                pool = ReadPool(self._connector, self._read_pool_size)
                await pool.open()
                self._read_pool = pool
            elif journal_mode != "memory":
                logger.warning(
                    "The sensor database is in %s journal mode, not WAL; reads "
                    "outside write transactions are serialized with them",
                    journal_mode,
                )
        except BaseException:
            await self.close()
            raise
        return self

    async def close(self) -> None:
        # Readers first: the last connection to close checkpoints the WAL
        # into the database file and removes it, and that should be the
        # writer.
        pool, self._read_pool = self._read_pool, None
        if pool is not None:
            await pool.close()
        await super().close()

    # Reads from outside the transaction take the committed-read path.
    @_aiosqlite_result
    async def execute(
        self, sql: str, parameters: Iterable[Any] | None = None
    ) -> aiosqlite.Cursor:
        if parameters is None:
            parameters = []
        if self.coordinator._mode() is _Mode.OUTSIDE:
            return await self._execute(_committed_read, sql, parameters)
        cursor = await self._execute(self._conn.execute, sql, parameters)
        return aiosqlite.Cursor(self, cursor)

    @_aiosqlite_result
    async def execute_fetchall(
        self, sql: str, parameters: Iterable[Any] | None = None
    ) -> Iterable[sqlite3.Row]:
        if parameters is None:
            parameters = []
        if self.coordinator._mode() is _Mode.OUTSIDE:
            cursor = await self._execute(_committed_read, sql, parameters)
            return await cursor.fetchall()
        return await self._execute(self._execute_fetchall, sql, parameters)

    # Every operation of the connection and its cursors goes through here.
    async def _execute(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        if fn is _committed_read:
            return await self._read_committed(*args)
        return await self._submit(self.coordinator._mode(), fn, args, kwargs)

    async def _read_committed(self, sql: str, parameters: Any) -> CommittedCursor:
        """One read that sees only committed data."""
        if not self._running or not self._connection:
            raise ValueError("Connection closed")
        row_factory = self._conn.row_factory
        pool = self._read_pool
        if pool is not None:
            result = await pool.read(sql, parameters, row_factory)
        else:
            await self.coordinator._wait_until_idle()
            # Queued now, before this task next yields: it runs before any
            # BEGIN queued after it.
            result = await self._submit(
                _Mode.OUTSIDE, _read_rows, (sql, parameters, row_factory), {}, raw=True
            )
        return CommittedCursor(result, self._iter_chunk_size)

    def _submit(
        self,
        mode: _Mode,
        fn: Any,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        raw: bool = False,
    ) -> asyncio.Future[Any]:
        """Queue ``fn`` on the connection thread under ``mode``."""
        if not self._running or not self._connection:
            raise ValueError("Connection closed")
        future = asyncio.get_running_loop().create_future()
        self._tx.put_nowait((future, partial(self._guarded, mode, fn, args, kwargs, raw)))
        return future

    def _guarded(
        self,
        mode: _Mode,
        fn: Any,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        raw: bool,
    ) -> Any:
        """Run one operation on the connection thread under ``mode``."""
        conn = self._conn
        read_only = mode not in _WRITABLE
        if self._query_only is not read_only:
            self._thread_mode = _Mode.COORDINATOR
            conn.execute(f"PRAGMA query_only = {1 if read_only else 0} {_TAG}")
            self._query_only = read_only
        self._thread_mode = mode
        try:
            if raw:
                return fn(conn, *args, **kwargs)
            return fn(*args, **kwargs)
        except sqlite3.DatabaseError as exc:
            translated = _translate(exc, read_only)
            if translated is not None:
                raise translated from exc
            raise
        finally:
            self._thread_mode = _Mode.COORDINATOR

    def _authorize(
        self,
        action: int,
        arg1: str | None,
        arg2: str | None,
        db_name: str | None,
        trigger: str | None,
    ) -> int:
        """SQLite authorizer: transaction control only from the coordinator."""
        if self._thread_mode in (_Mode.COORDINATOR, _Mode.TEST_SEED):
            # A test fixture seeding rows may shape the database freely; a
            # transaction it leaves open makes the next coordinator BEGIN fail.
            return sqlite3.SQLITE_OK
        if action in (sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT):
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_PRAGMA and arg2 is not None:
            pragma = (arg1 or "").lower()
            if pragma in ("query_only", "journal_mode"):
                return sqlite3.SQLITE_DENY
            if pragma == "foreign_keys" and arg2.strip().lower() in _FALSE_VALUES:
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    async def commit(self) -> None:
        """Refused: the coordinator commits. A test fixture's seed statements
        autocommit, so its ``commit()`` while nothing is open does nothing."""
        if self.coordinator._mode() is _Mode.TEST_SEED:
            return
        raise TransactionControlError(
            "commit() on the shared connection: the write coordinator commits "
            "when coordinator.transaction() exits"
        )

    async def rollback(self) -> None:
        """Refused: the coordinator rolls back. See ``commit``."""
        if self.coordinator._mode() is _Mode.TEST_SEED:
            return
        raise TransactionControlError(
            "rollback() on the shared connection: raise inside "
            "coordinator.transaction() to roll it back"
        )


def _configure(conn: sqlite3.Connection, connection: CoordinatedConnection) -> str:
    """Set up the shared connection; return the database's journal mode."""
    conn.row_factory = aiosqlite.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    # Persistent: stored in the database file. A private in-memory database
    # answers "memory".
    journal_mode = str(conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]).lower()
    conn.set_authorizer(connection._authorize)
    return journal_mode


def connect_database(
    database: str | Path,
    *,
    long_hold_seconds: float = DEFAULT_LONG_HOLD_SECONDS,
    iter_chunk_size: int = 64,
    read_pool_size: int = READ_POOL_SIZE,
    **kwargs: Any,
) -> CoordinatedConnection:
    """Open a coordinated connection: ``await`` it or use ``async with``.

    Rows are ``aiosqlite.Row``, foreign keys are on, the database is in WAL
    mode, every write must be inside ``coordinator.transaction()``, and
    reads from outside a transaction see only committed data.
    """
    location = str(database)

    def connector() -> sqlite3.Connection:
        return sqlite3.connect(location, isolation_level=None, **kwargs)

    connection = CoordinatedConnection(
        connector,
        iter_chunk_size,
        long_hold_seconds=long_hold_seconds,
        read_pool_size=read_pool_size,
    )
    return connection


def coordinator_for(db: Any) -> WriteCoordinator:
    """The coordinator of ``db``: a ``CoordinatedConnection``, or a wrapper
    that forwards attribute access to one."""
    coordinator = getattr(db, "coordinator", None)
    if not isinstance(coordinator, WriteCoordinator):
        raise TypeError(
            "this connection has no write coordinator; open it with "
            "squirrelops_home_sensor.db.coordinator.connect_database"
        )
    return coordinator


def transaction(
    db: Any,
    *,
    label: str | None = None,
    foreign_keys: bool = True,
    before_begin: Callable[[], Awaitable[None]] | None = None,
) -> contextlib.AbstractAsyncContextManager[Transaction]:
    """``coordinator_for(db).transaction(...)``."""
    return coordinator_for(db).transaction(
        label=label or _caller_label(),
        foreign_keys=foreign_keys,
        before_begin=before_begin,
    )


async def execute_script(db: Any, script: str) -> None:
    """Run a multi-statement SQL script inside the caller's transaction.

    ``executescript`` would commit first; this runs one statement at a time.
    """
    for statement in split_statements(script):
        await db.execute(statement)


def split_statements(script: str) -> Iterable[str]:
    """Split a script into complete statements (trigger bodies kept whole)."""
    buffer = ""
    for piece in script.split(";"):
        buffer += piece + ";"
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            buffer = ""
            if statement.strip(";").strip():
                yield statement
    if buffer.strip(";").strip():
        yield buffer.strip()
