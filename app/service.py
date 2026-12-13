import base64
from cryptography.hazmat.primitives import serialization
from . import pki, remote
from datetime import date, datetime, timezone
from .public_keys import inspect_public_key
import secrets
from .security import matches, password_hash, token_hash
from .login_guard import DUMMY_HASH, admit


class Problem(Exception):
    def __init__(self, message, status=400):
        """Сохраняет описание ошибки и HTTP-статус ответа."""
        self.status = status
        super().__init__(message)


def first(rows, message='Запись не найдена'):
    """Возвращает первую запись или сообщает об отсутствии данных с кодом 404."""
    if not rows:
        raise Problem(message, 404)
    return rows[0]


def string(data, key, limit=160, optional=False):
    """Извлекает строковое поле и проверяет его обязательность и длину."""
    value = data.get(key, '')
    if not isinstance(value, str):
        raise Problem('Ожидается текст в поле «' + key + '»')
    if key != 'password':
        value = value.strip()
    if (not value and not optional) or len(value) > limit:
        raise Problem('Проверьте поле «' + key + '»')
    return value


def number(data, key):
    """Проверяет диапазон числового идентификатора и возвращает целое число."""
    try:
        value = int(data.get(key, ''))
        if not 0 < value < 2**63:
            raise ValueError
        return value
    except (TypeError, ValueError):
        raise Problem('Выберите запись для поля «' + key + '»')


def day(value):
    """Преобразует дату в формате ISO в объект date."""
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        raise Problem('Дата должна иметь формат ГГГГ-ММ-ДД')


def period_filters(data, column, timestamps=False):
    """Формирует условия SQL и параметры выборки для заданного периода."""
    start = day(data['from']) if data.get('from') else None
    end = day(data['until']) if data.get('until') else None
    if start and end and start > end:
        raise Problem('Начало периода позже окончания', 422)
    where, args = '', []
    if start:
        where += ' AND ' + column + ' >= %s::date'
        args.append(str(start))
    if end:
        where += ' AND ' + column + (' < (%s::date+1)' if timestamps else ' <= %s::date')
        args.append(str(end))
    return where, args


def require_role(user, *roles):
    """Проверяет наличие у пользователя одной из разрешённых ролей."""
    if user['role'] not in roles:
        raise Problem('Доступ запрещён', 403)


def log(q, actor, action, detail=''):
    """Записывает действие пользователя и его подробности в журнал аудита."""
    q('INSERT INTO audit(actor_id,action,detail) VALUES(%s,%s,%s)', (actor, action, detail))


def login(q, data):
    """Проверяет учётные данные и при успешном входе возвращает токен нового сеанса."""
    name = string(data,'login')
    password = string(data,'password',256)
    if not admit(name):
        raise Problem('Слишком много попыток входа. Повторите через минуту.',429)
    rows = q('SELECT * FROM users WHERE login=%s AND active FOR SHARE',(name,))
    if not matches(password, rows[0]['password_hash'] if rows else DUMMY_HASH) or not rows:
        return None
    uid = rows[0]['id']
    token = secrets.token_urlsafe(32)
    q("INSERT INTO sessions VALUES(%s,%s,now()+interval '8 hours')",(token_hash(token),uid))
    log(q,uid,'Вход в систему')
    return token


def identity(q, token):
    """Находит пользователя по токену действующего сеанса."""
    rows = q('''SELECT u.id,u.login,u.role,u.owner_id,s.token_hash AS session_id FROM users u JOIN sessions s ON s.user_id=u.id
                WHERE u.active AND s.token_hash=%s AND s.expires_at>now() FOR SHARE OF u''',(token_hash(token),))
    if not rows:
        raise Problem('Войдите в систему',401)
    return rows[0]


def owned(user, alias):
    """Формирует условие выборки по владельцу с учётом роли пользователя."""
    if user['role']=='user':
        return f' AND {alias}.owner_id=%s', [user['owner_id']]
    return '', []


def options(q,u):
    """Загружает доступные пользователю варианты для полей формы."""
    clause,args=owned(u,'k')
    return dict(cas=q('SELECT * FROM authorities WHERE configured ORDER BY name'),
                keys=q('SELECT k.id,k.label,k.owner_id,k.algorithm,k.fingerprint,k.source_name,k.expires_on,k.compromised_at,k.pos_verified,k.public_der IS NOT NULL AS uploaded,o.name AS owner FROM keys k JOIN owners o ON o.id=k.owner_id WHERE true'+clause+' ORDER BY k.id',args),
                targets=q('SELECT id,serial,ca_id,key_id,status FROM registry k WHERE true'+clause+' ORDER BY id DESC',args))


def open_inbox(q, user):
    """Загружает входящие записи и отмечает просмотр только для возвращённых строк."""
    uid, role, owner = user['id'], user['role'], user['owner_id']
    q('SELECT pg_advisory_xact_lock(-(%s::bigint))',(uid,))
    rows = q("""SELECT n.id,n.kind,n.due,n.created_at,n.certificate_id,n.key_id,NULL::bigint AS request_id,
                       coalesce(c.serial,k.label,i.component) AS object,i.detail,r.read_at
                FROM recipients r JOIN notices n ON n.id=r.notice_id
                LEFT JOIN certificates c ON c.id=n.certificate_id
                LEFT JOIN keys k ON k.id=coalesce(n.key_id,c.key_id)
                LEFT JOIN incidents i ON i.id=n.incident_id
                WHERE r.user_id=%s AND ((%s='system')=(n.incident_id IS NOT NULL))
                  AND (%s<>'user' OR k.owner_id=%s)
                UNION ALL
                SELECT e.id,e.state,e.at::date,e.at,NULL,NULL,e.request_id,
                       'Заявка № '||e.request_id,NULL,seen.read_at
                FROM request_events e JOIN requests req ON req.id=e.request_id
                JOIN keys k ON k.id=req.key_id
                LEFT JOIN request_event_reads seen ON seen.event_id=e.id AND seen.user_id=%s
                WHERE %s='security' OR (%s='user' AND k.owner_id=%s)
                ORDER BY created_at DESC,id DESC""",(uid,role,role,owner,uid,role,role,owner))
    unread = [row for row in rows if row['read_at'] is None]
    if unread:
        opened = q('SELECT now() AS at')[0]['at']
        notice_ids = ','.join(str(r['id']) for r in unread if r['request_id'] is None)
        event_ids = ','.join(str(r['id']) for r in unread if r['request_id'] is not None)
        if notice_ids:
            q("""UPDATE recipients SET read_at=now() WHERE user_id=%s AND read_at IS NULL
                 AND notice_id=ANY(string_to_array(%s,',')::bigint[])""",(uid,notice_ids))
        if event_ids:
            q("""INSERT INTO request_event_reads(user_id,event_id)
                 SELECT %s,unnest(string_to_array(%s,',')::bigint[])
                 ON CONFLICT DO NOTHING""",(uid,event_ids))
        for row in unread:
            row['read_at']=opened
    return dict(rows=rows)


def page(q,u,name,d):
    """Собирает данные раздела с учётом прав пользователя и фильтров."""
    uid=u['id']
    if name in ('registry','card','requests','request','keys','authorities'):
        require_role(u,'security','ra_officer','user')
    if name=='registry':
        clause,args=owned(u,'r')
        for key,col in [('ca','r.ca_id'),('status','r.status')]:
            if d.get(key):
                clause+=' AND '+col+'=%s'
                args.append(number(d,key) if key=='ca' else d[key])
        dates, bounds = period_filters(d,'r.valid_until')
        clause += dates
        args.extend(bounds)
        if d.get('q'):
            term='%'+string(d,'q')+'%'
            clause+=' AND (r.serial ILIKE %s OR r.owner ILIKE %s OR r.key_label ILIKE %s OR EXISTS (SELECT 1 FROM keys k WHERE k.id=r.key_id AND k.source_name ILIKE %s))'
            args.extend([term]*4)
        return dict(rows=q('SELECT * FROM registry r WHERE true'+clause+' ORDER BY r.id DESC',args),cas=q('SELECT * FROM authorities ORDER BY name'))
    if name=='card':
        clause,args=owned(u,'r')
        c=first(q('SELECT r.*,c.pem IS NOT NULL AS signed,k.source_name,k.public_der IS NOT NULL AS uploaded FROM registry r JOIN certificates c ON c.id=r.id JOIN keys k ON k.id=r.key_id WHERE r.id=%s'+clause,[number(d,'id')]+args))
        events=q('''SELECT e.*,a.login,r.kind AS operation,
                           CASE WHEN e.kind='revoke' THEN c.revoked_reason ELSE r.reason END AS reason
                    FROM certificate_events e JOIN certificates c ON c.id=e.certificate_id
                    LEFT JOIN requests r ON r.id=e.request_id
                    LEFT JOIN request_events finished ON finished.request_id=r.id AND finished.state='done'
                    LEFT JOIN users a ON a.id=coalesce(e.emergency_actor_id,finished.actor_id)
                    WHERE e.certificate_id=%s ORDER BY e.at,e.id''',(c['id'],))
        log(q,uid,'Просмотр карточки сертификата',str(c['id']))
        return dict(card=c,events=events)
    if name=='certificate_pem':
        require_role(u,'ra_officer','auditor','user')
        clause,args=owned(u,'k')
        record=first(q('SELECT c.pem FROM certificates c JOIN keys k ON k.id=c.key_id WHERE c.id=%s AND c.pem IS NOT NULL'+clause,[number(d,'id')]+args))
        log(q,uid,'Скачивание сертификата PEM',str(number(d,'id')))
        return record
    if name=='public_key':
        require_role(u,'security','ra_officer','user')
        clause,args=owned(u,'k')
        return first(q("SELECT k.id,k.source_name,encode(k.public_der,'base64') AS encoded FROM keys k WHERE k.id=%s AND k.public_der IS NOT NULL"+clause,[number(d,'id')]+args))
    if name=='keys':
        data=options(q,u)
        if u['role']=='user':
            data.update(user_id=uid,challenge=u['session_id'])
        if d.get('id'):
            kid=number(d,'id')
            data['keys']=[first([row for row in data['keys'] if row['id']==kid])]
        data['algorithms']=q('SELECT name FROM algorithms WHERE active ORDER BY name')
        data['owners']=q('SELECT * FROM owners ORDER BY name') if u['role']=='ra_officer' else []
        return data
    if name=='directory':
        require_role(u,'security')
        return dict(owners=q('SELECT * FROM owners ORDER BY name'),algorithms=q('SELECT * FROM algorithms ORDER BY name'))
    if name=='authorities':
        return dict(rows=q('SELECT * FROM authorities WHERE configured ORDER BY id'))
    if name=='requests':
        data=options(q,u)
        clause,args=owned(u,'k')
        if d.get('state'):
            clause+=' AND r.state=%s'
            args.append(d['state'])
        data['rows']=q('''SELECT r.*,o.name AS owner,a.name AS authority FROM requests r JOIN keys k ON k.id=r.key_id
                          JOIN owners o ON o.id=k.owner_id JOIN authorities a ON a.id=r.ca_id WHERE true'''+clause+' ORDER BY id DESC',args)
        return data
    if name=='request':
        clause,args=owned(u,'k')
        item=first(q('''SELECT r.*,a.name AS authority,k.label AS key_label FROM requests r JOIN keys k ON k.id=r.key_id
                       JOIN authorities a ON a.id=r.ca_id WHERE r.id=%s'''+clause,[number(d,'id')]+args))
        return dict(item=item,events=q('SELECT e.*,u.login FROM request_events e JOIN users u ON u.id=e.actor_id WHERE request_id=%s ORDER BY e.at,e.id',(item['id'],)),
                    result=q('SELECT id,serial FROM certificates WHERE request_id=%s',(item['id'],)))
    if name=='notifications':
        require_role(u,'system','security','user')
        q('SELECT notify_due()')
        return open_inbox(q,u)
    if name=='reports':
        require_role(u,'security','auditor')
        today=datetime.now(timezone.utc).date()
        start=day(d.get('start',today.replace(day=1))); end=day(d.get('end',today))
        if start>end:raise Problem('Начало периода позже окончания',422)
        ca=number(d,'ca') if d.get('ca') else None
        where=' WHERE a.id=%s' if ca else ''
        rows=q('''SELECT a.id,a.name,count(e.id) FILTER(WHERE e.kind='issue') AS issued,
                  count(e.id) FILTER(WHERE e.kind='revoke') AS revoked FROM authorities a
                  LEFT JOIN certificates c ON c.ca_id=a.id LEFT JOIN certificate_events e ON e.certificate_id=c.id
                  AND e.at >= %s::date AND e.at < (%s::date+1)'''+where+' GROUP BY a.id ORDER BY a.name',
               [str(start),str(end)]+([ca] if ca else []))
        states=q('SELECT status,count(*) AS total FROM registry'+(' WHERE ca_id=%s' if ca else '')+' GROUP BY status ORDER BY status',[ca] if ca else [])
        return dict(rows=rows,states=states,cas=q('SELECT * FROM authorities ORDER BY name'),start=start,end=end)
    if name in ('audit','audit/export'):
        require_role(u,'security','auditor')
        export=name=='audit/export'
        if export:
            if d.get('format','csv')!='csv':
                raise Problem('Поддерживается формат CSV')
            d={**d,'until':d.get('to',d.get('until',''))}
        log(q,uid,'Экспорт аудита CSV' if export else 'Просмотр аудита')
        term='%'+string(d,'q',optional=True)+'%'
        dates,bounds=period_filters(d,'a.at',timestamps=True)
        if d.get('result'):
            if d['result'] not in ('success','denied'):raise Problem('Некорректный результат')
            dates+=' AND a.outcome=%s'
            bounds.append(d['result'])
        return dict(rows=q("""SELECT a.*,coalesce(u.login,'—') AS actor FROM audit a LEFT JOIN users u ON u.id=a.actor_id
                          WHERE (a.action ILIKE %s OR u.login ILIKE %s OR a.detail ILIKE %s)"""+dates+' ORDER BY a.id DESC'+('' if export else ' LIMIT 250'),[term,term,term]+bounds))
    if name=='users':
        require_role(u,'system','security')
        return dict(rows=q('SELECT id,login,role,active FROM users ORDER BY id'))
    if name=='incidents':
        require_role(u,'system')
        return dict(rows=q('SELECT * FROM incidents ORDER BY id DESC'))
    raise Problem('Раздел не найден',404)


def mutate(q,u,action,d):
    """Выполняет разрешённое действие и возвращает целевой раздел и идентификатор записи."""
    uid=u['id']
    if action=='compromise':
        require_role(u,'ra_officer')
        kid=number(d,'id')
        key=first(q('SELECT id,compromised_at FROM key_registrations WHERE id=%s FOR UPDATE',(kid,)))
        if not key['compromised_at']:
            q('UPDATE key_registrations SET compromised_at=now() WHERE id=%s',(kid,))
            rows=q('''INSERT INTO certificate_revocations(certificate_id,emergency_actor_id)
                      SELECT id,%s FROM certificates WHERE key_id=%s AND revoked_at IS NULL
                      AND current_date BETWEEN valid_from AND valid_until
                      ON CONFLICT(certificate_id) DO NOTHING RETURNING certificate_id''',(uid,kid))
            log(q,uid,'Компрометация ключа',f'{kid} · отозвано {len(rows)}')
        return 'keys',kid
    if action in ('key','generated_key'):
        require_role(u,'ra_officer','user')
        if action=='generated_key':
            require_role(u,'user')
            if not d.get('expires_on') or day(d['expires_on']) < datetime.now(timezone.utc).date():
                raise Problem('Укажите сегодняшнюю или будущую дату окончания ключа.',422)
            from .possession import verified_spki
            try:
                d['public_key']=verified_spki(uid,u['session_id'],d.get('challenge'),d.get('spki_pem'),d.get('signature'))
            except ValueError as error:
                raise Problem(str(error),400) from None
        owner=u['owner_id'] if u['role']=='user' else number(d,'owner_id')
        try:
            algorithm,fingerprint=inspect_public_key(d.get('public_key'))
        except ValueError as error:
            raise Problem(str(error),422) from None
        if not q('SELECT name FROM algorithms WHERE name=%s AND active FOR SHARE',(algorithm,)):
            raise Problem('Алгоритм недоступен для регистрации')
        source=string(d,'source_name')
        if any(not c.isprintable() for c in source):
            raise Problem('Недопустимое исходное имя ключа')
        label=string(d,'label',optional=True)
        material=q("""INSERT INTO key_material(fingerprint,algorithm,public_der)
                      VALUES(%s,%s,decode(%s,'base64'))
                      ON CONFLICT(fingerprint) DO UPDATE SET public_der=excluded.public_der
                      WHERE key_material.algorithm=excluded.algorithm
                      AND (key_material.public_der IS NULL OR key_material.public_der=excluded.public_der)
                      RETURNING fingerprint""",(fingerprint,algorithm,d['public_key']))
        if not material:
            raise Problem('Сохранённые параметры ключа расходятся с загруженным файлом.',409)
        row=q("""INSERT INTO key_registrations(owner_id,label,source_name,has_public_material,fingerprint,expires_on,pos_verified)
                       VALUES(%s,%s,%s,true,%s,%s,%s)
                       ON CONFLICT(owner_id,fingerprint) DO UPDATE SET source_name=excluded.source_name,
                       has_public_material=true, pos_verified=excluded.pos_verified,
                       label=coalesce(nullif(%s,''),key_registrations.label), expires_on=coalesce(excluded.expires_on,key_registrations.expires_on)
                       WHERE NOT key_registrations.has_public_material RETURNING id""",
                    (owner,label or source,source,fingerprint,str(day(d['expires_on'])) if d.get('expires_on') else None,action=='generated_key',label))
        if not row and action=='generated_key':
            existing=q('SELECT id,label,source_name,expires_on,pos_verified FROM keys WHERE owner_id=%s AND fingerprint=%s',(owner,fingerprint))[0]
            if (existing['label'],existing['source_name'],str(existing['expires_on']))==(label or source,source,d['expires_on']):
                if not existing['pos_verified']:
                        q('UPDATE key_registrations SET pos_verified=true WHERE id=%s',(existing['id'],))
                        log(q,uid,'Подтверждение владения ключом',str(existing['id']))
                return 'keys',existing['id']
        if not row:raise Problem('Этот открытый ключ уже зарегистрирован у владельца.',409)
        row=row[0]
        dest='keys'
    elif action=='owner':
        require_role(u,'security')
        name=string(d,'name')
        if d.get('id'):
            row=first(q('UPDATE owners SET name=%s WHERE id=%s RETURNING id',(name,number(d,'id'))))
        else:
            row=first(q('INSERT INTO owners(name) VALUES(%s) RETURNING id',(name,)))
        dest='directory'
    elif action=='algorithm':
        require_role(u,'security')
        name=string(d,'name')
        active=d.get('active','yes')=='yes'
        q('INSERT INTO algorithms(name,active) VALUES(%s,%s) ON CONFLICT(name) DO UPDATE SET active=excluded.active',(name,active))
        log(q,uid,'Справочник алгоритмов',name)
        return 'directory',None
    elif action=='authority':
        require_role(u,'security')
        code=string(d,'code',36); name=string(d,'name')
        if d.get('id'):
            if 'remote_fingerprint' in d:raise Problem('Для смены корня создайте новую запись УЦ',422)
            row=first(q('UPDATE authorities SET code=%s,name=%s,active=%s WHERE id=%s RETURNING id',
                        (code,name,d.get('active','yes')=='yes',number(d,'id'))))
        else:
            raise Problem('УЦ регистрируются при запуске по настроенным профилям',422)
        dest='authorities'
    elif action=='create_request':
        require_role(u,'ra_officer','user')
        kind=string(d,'kind')
        if kind not in ('issue','revoke','renew'):raise Problem('Неизвестный вид заявки')
        target=None; reason=string(d,'reason',500,True)
        if kind!='issue':
            clause,args=owned(u,'r')
            target=first(q('SELECT * FROM registry r WHERE id=%s'+clause,[number(d,'target_id')]+args))
            if kind=='revoke' and (not reason or target['status']=='revoked'):raise Problem('Для отзыва нужен неотозванный сертификат и причина')
        if kind=='issue' and d.get('target_id'):raise Problem('Для первичного выпуска исходный сертификат не указывается')
        ca=target['ca_id'] if target else number(d,'ca_id')
        kid=target['key_id'] if kind=='revoke' else number(d,'key_id')
        clause,args=owned(u,'k')
        key=first(q('SELECT * FROM keys k WHERE id=%s'+clause,[kid]+args))
        if target and target['owner_id']!=key['owner_id']:raise Problem('Ключ принадлежит другому владельцу')
        if kind!='revoke':first(q('SELECT id FROM authorities WHERE id=%s AND active AND configured',(ca,)),'Выберите действующий УЦ')
        row=first(q('INSERT INTO request_headers(kind,reason) VALUES(%s,%s) RETURNING id',(kind,reason)))
        if kind=='issue':
            q('INSERT INTO issue_requests(request_id,ca_id,key_id) VALUES(%s,%s,%s)',(row['id'],ca,kid))
        elif kind=='renew':
            q('INSERT INTO renewal_requests(request_id,target_id,new_key_id) VALUES(%s,%s,%s)',(row['id'],target['id'],kid))
        else:
            q('INSERT INTO revocation_requests(request_id,target_id) VALUES(%s,%s)',(row['id'],target['id']))
        q("INSERT INTO request_events(request_id,actor_id,state) VALUES(%s,%s,'new')",(row['id'],uid))
        dest='request'
    elif action in ('approve','reject','execute'):
        require_role(u,'ra_officer')
        rid=number(d,'id')
        first(q('SELECT id FROM request_headers WHERE id=%s FOR UPDATE',(rid,)))
        item=first(q('''SELECT r.*,k.label,k.compromised_at,encode(k.public_der,'base64') AS spki FROM requests r
                        JOIN keys k ON k.id=r.key_id WHERE r.id=%s FOR SHARE OF k''',(rid,)))
        if uid==item['created_by'] or (action=='execute' and uid==item['approved_by']):
            raise Problem('Требуется независимый оператор УЦ',403)
        at=datetime.now(timezone.utc).replace(microsecond=0)
        pem=serial=end=None
        if action=='execute' and item['state']=='approved' and item['kind']!='revoke':
            if item['compromised_at']:
                raise Problem('Ключ скомпрометирован',409)
            if not item['spki']:
                raise Problem('Для выпуска требуется зарегистрированная открытая часть ключа')
            authority_row=first(q('SELECT (active AND configured) AS active,remote_fingerprint FROM authorities WHERE id=%s FOR SHARE',(item['ca_id'],)))
            pin=authority_row['remote_fingerprint']
            try:
                if pin:
                    if not authority_row['active']:
                        raise Problem('УЦ отключён',409)
                    if first(q('SELECT expires_on < current_date AS expired FROM keys WHERE id=%s',(item['key_id'],)))['expired']:
                        raise Problem('ключ истёк',400)
                    if item['target_id']:
                        first(q('SELECT id FROM certificate_records WHERE id=%s FOR UPDATE',(item['target_id'],)))
                        if q('SELECT certificate_id FROM certificate_revocations WHERE certificate_id=%s',(item['target_id'],)):
                            raise Problem('Исходный сертификат уже отозван',409)
                    cert=remote.issue(pin,item['operation_uuid'],item['spki'],item['label'])
                else:
                    cert=pki.issue(pki.registered_authority(q),base64.b64decode(item['spki']),item['label'],at)
            except ValueError as exc:
                raise Problem(str(exc)) from exc
            pem=base64.b64encode(cert.public_bytes(serialization.Encoding.PEM)).decode()
            serial=str(cert.serial_number)
            end=cert.not_valid_after_utc.date()
        q('SELECT process_request(%s,%s,%s,%s,%s,%s,%s)',(rid,action,uid,at,pem,serial,end))
        if action=='execute' and pem and pin:
            q('UPDATE certificate_records SET valid_from=%s WHERE request_id=%s',(cert.not_valid_before_utc.date().isoformat(),rid))
        return 'request',rid
    elif action=='read':
        require_role(u,'security','user','system')
        row=first(q('UPDATE recipients SET read_at=coalesce(read_at,now()) WHERE notice_id=%s AND user_id=%s RETURNING notice_id AS id',(number(d,'id'),uid)))
        return 'notifications',row['id']
    elif action in ('create_user','update_user'):
        if action=='create_user':
            require_role(u,'system')
            role='user'
            if d.get('role',role)!=role:
                raise Problem('Назначение роли запрещено',403)
            login_name=string(d,'login',64)
            pw=string(d,'password',256)
            if len(pw)<10:raise Problem('Пароль должен содержать не менее 10 символов')
            owner=first(q('INSERT INTO owners(name) VALUES(%s) RETURNING id',(string(d,'name'),)))['id'] if role=='user' else None
            row=first(q('INSERT INTO users(login,password_hash,role,owner_id) VALUES(%s,%s,%s,%s) RETURNING id',
                        (login_name,password_hash(pw),role,owner)))
        else:
            require_role(u,'security','system')
            target=number(d,'id')
            if target==uid:
                raise Problem('Собственный доступ менять нельзя',403)
            old=first(q('SELECT owner_id,login,role,active FROM users WHERE id=%s FOR UPDATE',(target,)))
            role=d.get('role',old['role'])
            active=old['active']
            if u['role']=='system':
                if 'role' in d:
                    raise Problem('Назначение роли запрещено',403)
                if d.get('active') not in ('yes','no'):
                    raise Problem('Укажите активность')
                active=d['active']=='yes'
            else:
                if old['role']=='system' or role not in ('security','ra_officer','auditor','user') or 'active' in d:
                    raise Problem('Изменение доступа запрещено',403)
            owner=old['owner_id']
            if role=='user' and owner is None:
                owner=first(q('INSERT INTO owners(name) VALUES(%s) RETURNING id',(old['login'],)))['id']
            row=first(q('UPDATE users SET role=%s,owner_id=%s,active=%s WHERE id=%s RETURNING id',(role,owner,active,target)))
            q('DELETE FROM sessions WHERE user_id=%s',(target,))
        dest='users'
    else:raise Problem('Операция не найдена',404)
    labels={'generated_key':'Создание и регистрация ключа','owner':'Справочник владельцев','key':'Регистрация ключа','authority':'Справочник УЦ','create_request':'Регистрация заявки','create_user':'Создание пользователя','update_user':'Изменение доступа'}
    log(q,uid,labels[action],str(row['id']))
    return dest,row['id']
