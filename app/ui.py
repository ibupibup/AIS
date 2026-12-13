"""Формирование HTML-страниц на сервере."""
from datetime import date, datetime, timedelta, timezone
from .public_keys import SUPPORTED
from html import escape
from urllib.parse import urlencode

LABEL={'active':'Действует','future':'Срок не начался','expired':'Срок истёк','revoked':'Отозван',
       'issue':'Выпуск','renew':'Перевыпуск','revoke':'Отзыв','new':'Зарегистрирована','approved':'Одобрена',
       'rejected':'Отклонена','done':'Выполнена','soon':'Срок приближается','incident':'Сбой системы',
       'user':'Пользователь','security':'Администратор ИБ','ra_officer':'Оператор УЦ','auditor':'Аудитор','system':'Администратор системы'}
NAV={'registry':'Сертификаты','keys':'Сведения о ключах','requests':'Заявки','authorities':'Удостоверяющие центры',
     'directory':'Владельцы и алгоритмы','notifications':'Уведомления','reports':'Отчёты','audit':'Журнал аудита','users':'Пользователи','incidents':'События системы'}
TITLES={**NAV,'card':'Карточка сертификата','request':'Карточка заявки','login':'Вход в систему','error':'Операция не выполнена'}


def h(v):
    """Экранирует значение для HTML и заменяет отсутствующее значение тире."""
    return escape(str(v if v is not None else '—'),quote=True)


def when(v):
    """Форматирует дату и время с точностью до секунды."""
    if not v:return '—'
    return h(str(v).replace('T',' ')[:19])


def badge(v):
    """Выводит цветную метку с локализованным названием состояния."""
    return f'<span class="badge {h(v)}">{h(LABEL.get(v,v))}</span>'


def link(title,page,**params):
    """Создаёт ссылку на раздел с параметрами запроса."""
    url='/api/'+page+('?' + urlencode(params) if params else '')
    return f'<a href="{h(url)}">{h(title)}</a>'


def field(label,key,value='',kind='text',required=False):
    """Формирует подписанное поле ввода заданного типа."""
    attr=' required' if required else ''
    return f'<label>{h(label)}<input type="{kind}" name="{key}" value="{h(value)}"{attr}></label>'


def select(label,key,options,current=''):
    """Создаёт раскрывающийся список и отмечает выбранный вариант."""
    opts=''.join(f'<option value="{h(v)}"'+(' selected' if str(v)==str(current) else '')+f'>{h(t)}</option>' for v,t in options)
    return f'<label>{h(label)}<select name="{key}">{opts}</select></label>'


def hidden(key,val):
    """Формирует скрытое поле формы."""
    return f'<input type="hidden" name="{key}" value="{h(val)}">'


def form(action,body,button,method='post'):
    """Объединяет поля и кнопку отправки в форму для заданного действия."""
    return f'<form method="{method}" action="/api/{action}">{body}<button>{h(button)}</button></form>'


def panel(title,body):
    """Оформляет содержимое раздела с заголовком."""
    return f'<section class="panel"><h2>{h(title)}</h2>{body}</section>'


def table(headers,rows):
    """Строит HTML-таблицу по заголовкам и строкам."""
    rows=list(rows)
    head=''.join('<th>'+h(n)+'</th>' for n in headers)
    body=''.join('<tr>'+''.join('<td>'+str(cell)+'</td>' for cell in r)+'</tr>' for r in rows)
    if not body:body=f'<tr><td colspan="{len(headers)}" class="empty">Записей нет</td></tr>'
    return '<div class="scroll"><table><thead><tr>'+head+'</tr></thead><tbody>'+body+'</tbody></table></div>'


def metrics(items):
    """Отображает набор показателей с подписями."""
    return '<div class="metrics">'+''.join(f'<div><span>{h(label)}</span><strong>{h(v)}</strong></div>' for label,v in items)+'</div>'


def register_summary(rows, inbox):
    """Рассчитывает и выводит сводку по текущей выборке реестра."""
    total = len(rows)
    active = sum(r['status']=='active' for r in rows)
    pct = round(active*100/total) if total else 0
    chart = (f'<svg viewBox="0 0 44 44" aria-hidden="true"><circle class="track" cx="22" cy="22" r="17"/>'
             f'<circle class="arc" cx="22" cy="22" r="17" pathLength="100" stroke-dasharray="{pct} 100"/></svg>')
    return ('<section class="overview"><div><h2>Состояние выборки</h2><p>Доля действующих сертификатов</p>'
            + (link('Проверить уведомления','notifications') if inbox else '') +'</div><div class="ring">'+chart+f'<b>{pct}%</b></div></section>')


def detail(title,pairs):
    """Оформляет карточку записи из пар названий и значений."""
    return panel(title,'<dl>'+''.join(f'<dt>{h(k)}</dt><dd>{v}</dd>' for k,v in pairs)+'</dl>')


def opts(rows,key):
    """Преобразует записи в пары идентификаторов и подписей для списка выбора."""
    return [(r['id'],r[key]) for r in rows]


def key_cells(row):
    """Готовит ячейки таблицы для одной регистрации ключа."""
    return [h(row['label']),h(row['source_name']),h(row['owner']),h(row['algorithm']),h(row['expires_on']),'Подтверждено' if row['pos_verified'] else 'Не подтверждено',
            link('Скачать PEM','public_key',id=row['id']) if row['uploaded'] else 'Файл не загружен']


def content(name,data,u,filters):
    """Формирует содержимое выбранного раздела с учётом роли и фильтров."""
    if name=='login':
        return panel('Личная учётная запись',form('login',field('Логин','login',required=True)+field('Пароль','password',kind='password',required=True),'Войти'))
    if name=='error':
        return '<div role="alert" class="error">'+h(data['message'])+'</div>'+('<a href="/login">Вернуться ко входу</a>' if data['back']=='login' else link('Вернуться в раздел',data['back']))
    security=u['role']=='security'
    ra=u['role']=='ra_officer'
    if name=='registry':
        rows=data['rows']
        summary=metrics([('В выборке',len(rows)),('Действуют',sum(r['status']=='active' for r in rows)),('Отозваны',sum(r['status']=='revoked' for r in rows))])
        search=form('registry',field('Номер, владелец или ключ','q',filters.get('q',''))+
                    select('Удостоверяющий центр','ca',[('','Все УЦ')]+opts(data['cas'],'name'),filters.get('ca'))+
                    select('Состояние','status',[('','Все состояния')]+[(v,LABEL[v]) for v in ('active','revoked','expired','future')],filters.get('status'))+field('Окончание срока с','from',filters.get('from',''),'date')+field('Окончание срока по','until',filters.get('until',''),'date'),'Найти','get')
        return '<div class="actions"><a href="/ca.pem">Скачать сертификат УЦ</a><a href="/crl.pem">Скачать CRL</a></div>'+summary+register_summary(rows,not ra)+panel('Поиск в реестре',search)+panel('Реестр сертификатов',table(['Серийный номер','Владелец','УЦ','Действует до','Состояние'],
          ([link(r['serial'],'card',id=r['id']),h(r['owner']),h(r['authority']),h(r['valid_until']),badge(r['status'])] for r in rows)))
    if name=='card':
        c=data['card']
        certificate_file=(f'<a href="/api/certificates/{c["id"]}/pem">Скачать сертификат PEM</a>' if c['signed'] and u['role'] in ('ra_officer','user') else 'Подписан' if c['signed'] else 'Историческая карточка без PEM')
        return detail(c['serial'],[('Сертификат X.509',certificate_file),('Состояние',badge(c['status'])),('Владелец',h(c['owner'])),('Удостоверяющий центр',h(c['authority'])),
          ('Период действия',h(c['valid_from'])+' — '+h(c['valid_until'])),('Заявка на выпуск',link('№ '+str(c['request_id']),'request',id=c['request_id'])),
          ('Имя ключа в реестре',h(c['key_label'])),('Исходное имя ключа',h(c['source_name'])),('Открытая часть',link('Скачать PEM','public_key',id=c['key_id']) if c['uploaded'] else 'Файл не загружен'),('Алгоритм',h(c['algorithm'])),('Срок ключа',h(c['key_until'])),('Отпечаток',h(c['fingerprint']))])+panel('События сертификата',
          table(['Дата и время (UTC)','Событие','Исполнитель','Заявка','Причина'],([when(r['at']),badge(r['kind']),h(r['login']),link(r['request_id'],'request',id=r['request_id']) if r['request_id'] else 'Экстренный отзыв',h(r['reason'] or '—')] for r in data['events'])))
    if name=='authorities':
        rows=data['rows']; edit=''
        if security:
            rid=filters.get('edit',''); old=next((r for r in rows if str(r['id'])==str(rid)),{})
            if old:
                edit=panel('Редактирование УЦ',form('authority',
                    hidden('id',old['id'])+field('Код','code',old['code'],required=True)+field('Наименование','name',old['name'],required=True)+
                    select('Доступность','active',[('yes','Доступен'),('no','Отключён')],'yes' if old['active'] else 'no'),'Сохранить'))
        return panel('Справочник УЦ',table(['Код','Наименование','Подпись','Материалы','Выпуск',''],([h(r['code']),h(r['name']),'Удалённый УЦ' if r.get('remote_fingerprint') else 'Внутренний УЦ',f'<a href="/ca.pem?ca={int(r["id"])}">Корень</a> · <a href="/crl.pem?ca={int(r["id"])}">CRL</a>','Доступен' if r['active'] else 'Отключён',link('Изменить',name,edit=r['id']) if security else ''] for r in rows)))+edit
    if name=='directory':
        owners=data['owners']
        edit=next((r for r in owners if str(r['id'])==filters.get('edit')), {})
        owner_table=table(['Владелец',''],([h(r['name']),link('Изменить','directory',edit=r['id'])] for r in owners))
        owner_form=form('owner',hidden('id',edit.get('id',''))+field('Имя владельца','name',edit.get('name',''),required=True),'Сохранить')
        algorithms=table(['Алгоритм','Доступность','Файлы SPKI'],([h(r['name']),'Активен' if r['active'] else 'Отключён','Принимаются' if r['active'] and r['name'] in SUPPORTED else 'Только учёт'] for r in data['algorithms']))
        algorithm_form=form('algorithm',field('Обозначение','name',required=True)+select('Доступность','active',[('yes','Активен'),('no','Отключён')]),'Сохранить')
        return panel('Владельцы',owner_table)+panel('Изменение владельца' if edit else 'Новый владелец',owner_form)+panel('Алгоритмы',algorithms)+panel('Добавить или изменить алгоритм',algorithm_form)
    if name=='keys':
        owner=select('Владелец','owner_id',opts(data['owners'],'name')) if ra else ''
        generator=''
        active=[row['name'] for row in data['algorithms'] if row['name'] in SUPPORTED]
        if u['role']=='user' and active:
            families=list(dict.fromkeys(profile.split()[0] for profile in active))
            primary='RSA' if 'RSA' in families else families[0]
            options=''
            for profile in active:
                family,strength=profile.split()
                flags=' hidden disabled' if family!=primary else ''
                if profile=='RSA 3072':flags+=' selected'
                options+=f'<option data-family="{family}" value="{profile}"{flags}>{strength}</option>'
            today=datetime.now(timezone.utc).date()
            generator=panel('Создать пару ключей',f'<form id="generate-form" action="#key-downloads" data-user-id="{u["id"]}" data-challenge="{h(data["challenge"])}">'+
                field('Имя при создании','source',required=True)+field('Имя в реестре при создании (по желанию)','alias')+
                select('Алгоритм','family',[(v,v) for v in families],primary)+
                '<label>Размер ключа / кривая<select name="profile">'+options+'</select></label>'+
                f'<label>Ключ действует до<input type="date" name="expires_on" min="{today}" value="{today+timedelta(days=365)}" required></label>'+
                '<label><input type="checkbox" name="protected_export">Защитить закрытый ключ паролем</label>'
                '<label>Пароль для файла<input name="export_password" type="password" autocomplete="new-password" disabled></label>'
                '<button>Создать и зарегистрировать</button></form><p>Открытая часть регистрируется автоматически. '
                'Без отметки о защите закрытый файл PKCS #8 сохраняется без пароля. Храните его в защищённом месте.</p>'
                '<p id="key-status" role="status"></p><div id="key-downloads" class="actions"></div>')
        elif u['role']=='user':
            generator=panel('Создать пару ключей','Для генерации требуется активный профиль RSA или ECDSA.')
        upload=panel('Зарегистрировать открытый ключ','<form method="post" id="register-key" action="/api/key">'+owner+
                '<label>Файл открытого ключа<input id="public-key" type="file" accept=".pem,.der,.pub" required></label>'+
                hidden('source_name','')+hidden('public_key','')+field('Имя в реестре (по желанию)','label')+
                field('Конец срока, если задан','expires_on',kind='date')+
                '<button>Зарегистрировать</button></form><p id="upload-status" role="alert"></p>'+
                '<noscript>Включите JavaScript для локальной проверки файла.</noscript>')
        headers=['Имя в реестре','Исходное имя','Владелец','Алгоритм','Срок','Владение','Открытая часть','Состояние']
        rows=[]
        for key in data['keys']:
            state='Скомпрометирован' if key['compromised_at'] else 'На учёте'
            if ra and not key['compromised_at']:
                state+=f'<details><summary>Компрометация</summary><p>Будут отозваны все действующие сертификаты ключа.</p>'+form(f'keys/{key["id"]}/compromise','','Подтвердить экстренный отзыв')+'</details>'
            rows.append(key_cells(key)+[state])
        listing=panel('Зарегистрированные ключи',table(headers,rows))
        listing='<div id="key-registry">'+listing+'</div>'
        return (listing+link('Все ключи','keys') if filters.get('id') else generator+(upload if ra or u['role']=='user' else '')+listing)+'<script src="/pkcs8.js" defer></script><script src="/keys.js" defer></script>'
    if name=='requests':
        rows=data['rows']
        grid=panel('Журнал заявок',table(['Номер','Операция','Владелец','УЦ','Состояние'],([link('№ '+str(r['id']),'request',id=r['id']),h(LABEL[r['kind']]),h(r['owner']),h(r['authority']),badge(r['state'])] for r in rows)))
        ca=select('Выпускающий УЦ','ca_id',opts([r for r in data['cas'] if r['active']],'name'))
        key=select('Ключ','key_id',[(r['id'],r['label']+' · '+r['owner']) for r in data['keys']])
        target=select('Исходный сертификат','target_id',opts(data['targets'],'serial'))
        revocable=select('Исходный сертификат','target_id',opts([r for r in data['targets'] if r['status']!='revoked'],'serial'))
        inputs={'issue':ca+key,'renew':target+key,'revoke':revocable+field('Причина отзыва','reason',required=True)}
        queue=form('requests',select('Статус заявки','state',[('','Все статусы')]+[(v,LABEL[v]) for v in ('new','approved','done','rejected')],filters.get('state')),'Показать','get')
        enabled={'issue':bool(data['keys']) and any(r['active'] for r in data['cas']),
                 'renew':bool(data['targets']) and bool(data['keys']),
                 'revoke':any(r['status']!='revoked' for r in data['targets'])}
        missing={'issue':'Для выпуска нужны зарегистрированный ключ и доступный УЦ.',
                 'renew':'Для перевыпуска нужен исходный сертификат.',
                 'revoke':'Нет сертификата, доступного для отзыва.'}
        sections=[]
        for kind,fields in inputs.items():
            if enabled[kind]:
                operation=form('create_request',hidden('kind',kind)+fields,'Подать заявку')
            else:
                operation='<p>'+missing[kind]+'</p>'
                if kind=='issue':
                    operation+=link('Перейти к ключам','keys')
            sections.append(panel(LABEL[kind],operation))
        return panel('Отбор заявок',queue)+grid+(''.join(sections) if not security else '')
    if name=='request':
        r=data['item']; rid=r['id']
        block=detail('Заявка № '+str(rid),[('Операция',h(LABEL[r['kind']])),('Статус',badge(r['state'])),('Ключ',h(r['key_label'])),('УЦ',h(r['authority'])),('Основание',h(r['reason'] or '—')),
           ('Исходный сертификат',link('Открыть карточку','card',id=r['target_id']) if r['target_id'] else '—'),
           ('Выпущен',link(data['result'][0]['serial'],'card',id=data['result'][0]['id']) if data['result'] else '—')])
        actions={'new':[('approve','Одобрить'),('reject','Отклонить')],'approved':[('execute','Выполнить операцию УЦ')]}
        if ra and r['state'] in actions and u['id']!=r['created_by'] and u['id']!=r['approved_by']:
            block+=panel('Решение по заявке','<div class="actions">'+''.join(form(a,hidden('id',rid),label) for a,label in actions[r['state']])+'</div>')
        return block+panel('История статусов',table(['Время (UTC)','Статус','Инициатор'],([when(e['at']),badge(e['state']),h(e['login'])] for e in data['events'])))
    if name=='reports':
        rows=data['rows']
        return panel('Параметры отчёта',form('reports',select('Выпускающий УЦ','ca',[('','Все УЦ')]+opts(data['cas'],'name'),filters.get('ca'))+
           field('Начало периода','start',data['start'],'date',True)+field('Конец периода','end',data['end'],'date',True),'Сформировать','get'))+metrics([
           ('Выпусков за период',sum(r['issued'] for r in rows)),('Отзывов за период',sum(r['revoked'] for r in rows))])+panel('События за выбранный период',
           table(['Удостоверяющий центр','Выпущено','Отозвано'],([h(r['name']),r['issued'],r['revoked']] for r in rows)))+panel('Состояние реестра на сегодня',
           table(['Состояние','Количество','Детализация'],([badge(r['status']),r['total'],'—' if u['role']=='auditor' else link('Сертификаты','registry',ca=filters.get('ca',''),status=r['status'])] for r in data['states'])))
    if name=='notifications':
        entries=[]
        for row in data['rows']:
            if row['request_id']:
                obj=link(row['object'],'request',id=row['request_id'])
            elif row['certificate_id']:
                obj=link(row['object'],'card',id=row['certificate_id'])
            elif row['key_id']:
                obj=link(row['object'],'keys',id=row['key_id'])
            else:
                obj=link(row['object'],'incidents')
            if row['detail']:
                obj+=' · '+h(row['detail'])
            entries.append([badge(row['kind']),obj,when(row['created_at']),h(row['due']) if not row['request_id'] else '—',when(row['read_at'])])
        return panel('Входящие уведомления',table(['Событие','Объект','Время (UTC)','Дата по объекту','Прочитано (UTC)'],entries))
    if name=='audit':
        return link('Выгрузить CSV','audit/export',**{**filters,'format':'csv'})+panel('Отбор событий',form('audit',field('Действие, инициатор или объект','q',filters.get('q',''))+field('С даты','from',filters.get('from',''),'date')+field('По дату','until',filters.get('until',''),'date')+select('Результат','result',[('','Любой'),('success','Успешно'),('denied','Отказ')],filters.get('result')),'Найти','get'))+panel('Последние события',table(['Время (UTC)','Инициатор','Роль при событии','Действие','Результат','Подробности'],
          ([when(r['at']),h(r['actor']),h(LABEL.get(r['actor_role'],'—')),h(r['action']),'Отказ' if r['outcome']=='denied' else 'Успешно',h(r['detail'])] for r in data['rows'])))
    if name=='incidents':
        return panel('Технический журнал',table(['Время (UTC)','Компонент','Описание'],([when(r['at']),h(r['component']),h(r['detail'])] for r in data['rows'])))
    if name=='users':
        roles=[(k,LABEL[k]) for k in ('user','security','ra_officer','auditor')]
        return metrics([('Учётных записей',len(data['rows'])),('Активны',sum(r['active'] for r in data['rows'])),('Администраторы системы',sum(r['role']=='system' and r['active'] for r in data['rows']))])+panel('Учётные записи',table(['Логин','Роль','Доступ',''],([h(r['login']),h(LABEL[r['role']]),'Активен' if r['active'] else 'Отключён',link('Настроить','users',edit=r['id']) if r['id']!=u['id'] and (not security or r['role']!='system') else ''] for r in data['rows'])))+user_form(data['rows'],filters,roles,security)
    raise ValueError(name)


def user_form(rows,filters,roles,security):
    """Создаёт форму добавления или редактирования учётной записи."""
    old=next((r for r in rows if str(r['id'])==filters.get('edit')),None)
    if old:
        control = select('Роль','role',roles,old['role']) if security else select('Активность','active',[('yes','Активен'),('no','Отключён')],'yes' if old['active'] else 'no')
        return panel('Доступ · '+old['login'],form('update_user',hidden('id',old['id'])+control,'Сохранить'))
    if security:
        return ''
    return panel('Новая учётная запись',form('create_user',field('Логин','login',required=True)+field('Имя владельца','name',required=True)+
           field('Пароль (от 10 символов)','password',kind='password',required=True),'Создать'))


def render(name,data,user=None,filters=None,csrf=''):
    """Собирает полную HTML-страницу с навигацией и содержимым раздела."""
    body=content(name,data,user,filters or {})
    menus={'user':['registry','keys','requests','authorities','notifications'],
           'security':['registry','keys','requests','authorities','directory','notifications','reports','audit','users'],
           'ra_officer':['registry','keys','requests','authorities'], 'auditor':['audit','reports'],
           'system':['users','incidents','notifications']}
    title=TITLES[name]; nav='';account=''
    if user:
        nav=''.join(f'<a class="{("current" if k==name or (k,name) in [("registry","card"),("requests","request")] else "")}" href="/api/{k}">{h(NAV[k])}</a>' for k in menus[user['role']])
        account='<div class="account">'+h(user['login'])+'<small>'+h(LABEL[user['role']])+'</small>'+form('logout','','Выйти')+'</div>'
    html=f'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <script src="/theme.js"></script><title>{h(title)} · Сертификаты и ключи</title><link rel="stylesheet" href="/style.css"></head><body>
    <aside><div class="brand"><b>СК</b><span>Сертификаты<br>и ключи</span></div><nav>{nav}</nav>{account}</aside>
    <main><div class="toolbar"><span>{h(LABEL[user["role"]]) if user else "Доступ к системе"}</span><button id="theme" type="button">Сменить тему</button></div><header><h1>{h(title)}</h1></header>{body}</main></body></html>'''
    if user and csrf:
        import re
        html=re.sub(r'(<form method="post"[^>]*>)',lambda m:m.group(0)+hidden('_csrf',csrf),html)
    return html
