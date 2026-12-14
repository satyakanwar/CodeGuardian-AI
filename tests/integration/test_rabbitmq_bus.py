import asyncio
import socket

import pytest

from codeguardian.bus import RabbitMQEventBus
from codeguardian.schemas.v1 import Event, EventType


def _broker_up() -> bool:
    try:
        socket.create_connection(("127.0.0.1", 5672), timeout=1).close()
        return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not _broker_up(), reason="RabbitMQ not running on localhost:5672")


async def test_rabbitmq_topology_publish_consume_and_retry():
    bus = RabbitMQEventBus("amqp://guest:guest@127.0.0.1:5672/")
    await bus.ensure_topology()
    # drain leftovers
    async def drain(_e):
        return None
    stop = asyncio.Event()
    t = asyncio.create_task(bus.consume("scan", drain, stop))
    await asyncio.sleep(1)
    stop.set()
    await t

    evt = Event(event_type=EventType.PULL_REQUEST_OPENED, source="test", data={"pr": 7})
    await bus.publish(evt)
    attempts, stop = [], asyncio.Event()

    async def flaky(e):
        attempts.append(e.event_id)
        if len(attempts) == 1:
            raise RuntimeError("first attempt fails")
        stop.set()
    t = asyncio.create_task(bus.consume("scan", flaky, stop))
    await asyncio.wait_for(stop.wait(), 10)
    await t
    assert attempts == [evt.event_id, evt.event_id]  # redelivered after a failure
    await bus.close()
