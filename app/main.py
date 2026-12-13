import asyncio
from contextlib import asynccontextmanager,suppress
import logging
from fastapi import FastAPI,Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool
from .http import handle
from .store import connect


def scan():
    """Запускает проверку сроков под транзакционной блокировкой PostgreSQL."""
    with connect() as q:
        q('SELECT pg_advisory_xact_lock(447012)')
        q('SELECT notify_due()')


async def monitor():
    """Каждую минуту проверяет сроки и регистрирует сбои фоновой задачи."""
    while True:
        try:
            await run_in_threadpool(scan)
        except Exception:
            logging.getLogger('certdesk').exception('Не выполнена проверка сроков')
            try:
                def record():
                    """Сохраняет сообщение о сбое проверки сроков в журнале инцидентов."""
                    with connect() as q:
                        q("INSERT INTO incidents(component,detail) VALUES('Контроль сроков','Ошибка фоновой проверки')")
                await run_in_threadpool(record)
            except Exception:
                logging.getLogger('certdesk').error('Событие сохранено в журнале процесса')
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app):
    """Запускает мониторинг при старте приложения и останавливает его при завершении."""
    task=asyncio.create_task(monitor())
    try:yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):await task


app=FastAPI(title='Сертификаты и ключи',lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)


@app.api_route('/{path:path}',methods=['GET','POST'])
async def gateway(path:str,request:Request):
    """Ограничивает размер тела запроса и добавляет защитные заголовки к ответу."""
    payload=bytearray()
    async for chunk in request.stream():
        payload.extend(chunk)
        if len(payload)>16384:return Response(status_code=413)
    r=await run_in_threadpool(handle,request.method,'/'+path,request.url.query,dict(request.headers),bytes(payload))
    headers={**r.headers,'Content-Type':r.content_type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
             'Content-Security-Policy':"default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"}
    return Response(r.body,status_code=r.status,headers=headers)
