"""Проверка демонстрационного стенда в Chromium с сохранением снимков экрана."""
import argparse
import subprocess
from pathlib import Path
import secrets
from uuid import uuid4
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def main():
    """Запускает браузер и проверяет пользовательские сценарии для разных ролей."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', default='http://127.0.0.1:8000')
    parser.add_argument('--output', type=Path, default=ROOT / 'screenshots')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    tag = uuid4().hex[:8]
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        context = browser.new_context(base_url=args.url, viewport={'width': 1536, 'height': 1024},
                                      locale='ru-RU', timezone_id='UTC')
        page = context.new_page()
        print('Chromium',browser.version,flush=True)

        def screenshot(name):
            """Сохраняет снимок всей страницы в выбранном каталоге."""
            page.screenshot(path=args.output / (name + '.png'), full_page=True)

        def sign(login):
            """Входит в приложение под указанной учётной записью."""
            page.goto('/login')
            page.get_by_label('Логин').fill(login)
            page.get_by_label('Пароль').fill('Demo-' + login + '-2026')
            page.get_by_role('button', name='Войти').click()

        def open_section(name):
            """Переходит в раздел по названию ссылки в меню."""
            page.get_by_role('navigation').get_by_role('link', name=name, exact=True).click()

        sign('security')
        expect(page.get_by_role('heading', name='Сертификаты', exact=True)).to_be_visible()
        screenshot('01-registry')
        page.get_by_label('Номер, владелец или ключ').fill('Северова')
        page.get_by_label('Удостоверяющий центр').select_option('1')
        page.get_by_label('Состояние').select_option('revoked')
        page.get_by_role('button', name='Найти').click()
        expect(page.get_by_role('link', name='CD-0000000002')).to_have_count(0)
        screenshot('fig-16-filtered-registry')
        page.get_by_role('link', name='CD-0000000001').click()
        expect(page.get_by_text('Замена носителя')).to_be_visible()
        screenshot('02-card')

        open_section('Отчёты')
        page.get_by_label('Начало периода').fill('2025-01-01')
        page.get_by_label('Конец периода').fill('2025-01-31')
        for ca, name, issued, revoked in [('1','Внутренний УЦ',3,1)]:
            page.get_by_label('Выпускающий УЦ').select_option(ca)
            page.get_by_role('button', name='Сформировать').click()
            row = page.get_by_role('row').filter(has=page.get_by_role('cell', name=name, exact=True))
            expect(row.locator('td')).to_have_text([name, str(issued), str(revoked)])
            if ca == '1':
                screenshot('03-report')
        page.get_by_label('Начало периода').fill('2025-02-01')
        with page.expect_response(lambda r: '/api/reports?' in r.url) as invalid:
            page.get_by_role('button', name='Сформировать').click()
        assert invalid.value.status == 422
        expect(page.get_by_role('alert')).to_have_text('Начало периода позже окончания')
        screenshot('04-invalid-period')

        open_section('Удостоверяющие центры')
        page.get_by_role('row').filter(has=page.get_by_role('cell',name='INTERNAL',exact=True)).get_by_text('Изменить').click()
        issuer = 'УЦ отдела ' + tag
        page.get_by_label('Код', exact=True).fill('QA-' + tag)
        page.get_by_label('Наименование').fill(issuer)
        page.get_by_role('button', name='Сохранить').click()
        expect(page.get_by_role('cell', name=issuer, exact=True)).to_be_visible()
        screenshot('05-authorities')
        original = ''
        for kind in ['issue', 'renew', 'revoke']:
            sign('alice')
            open_section('Заявки')
            f = page.locator('form').filter(has=page.locator(f'input[value="{kind}"]'))
            if kind == 'issue':
                f.get_by_label('Выпускающий УЦ').select_option(label=issuer)
            else:
                f.get_by_label('Исходный сертификат').select_option(label=original)
            if kind == 'revoke':
                f.get_by_label('Причина отзыва').fill('Замена носителя')
            else:
                f.locator('select[name=key_id]').select_option('1')
            if kind == 'issue':
                screenshot('06-requests')
            f.get_by_role('button').click()
            ticket=page.url
            sign('ra1');page.goto(ticket)
            page.get_by_role('button', name='Одобрить').click()
            sign('ra2');page.goto(ticket)
            page.get_by_role('button', name='Выполнить операцию УЦ').click()
            expect(page.get_by_role('row').filter(has_text='Выполнена')).to_have_count(1)
            if kind in ('issue','renew'):
                original = page.locator('dt').filter(has_text='Выпущен').locator('xpath=following-sibling::dd[1]/a').inner_text()
            if kind == 'renew':
                screenshot('fig-19-renewal')
            if kind == 'revoke':
                screenshot('07-history')
        sign('security')
        open_section('Уведомления')
        expect(page.get_by_text('Рабочая станция А-01', exact=True)).to_be_visible()
        screenshot('08-notifications')
        sign('alice')
        open_section('Уведомления')
        screenshot('fig-20-owner-inbox')
        sign('security')
        open_section('Пользователи')
        page.get_by_role('row').filter(has=page.get_by_role('cell',name='boris',exact=True)).get_by_role('link').click()
        expect(page.locator('form[action="/api/update_user"] select[name=role]')).to_be_visible()
        screenshot('fig-22-role-assignment')
        open_section('Журнал аудита')
        screenshot('09-audit')

        context.clear_cookies()
        sign('sysadmin')
        expect(page.get_by_role('heading', name='Пользователи', exact=True)).to_be_visible()
        screenshot('10-users')
        open_section('События системы')
        expect(page.get_by_text('Проверка сроков')).to_be_visible()

        context.clear_cookies()
        sign('alice')
        open_section('Сведения о ключах')
        page.get_by_label('Имя при создании').fill('Исходный-' + tag)
        page.locator('#generate-form select[name=family]').select_option('ECDSA')
        page.get_by_label('Размер ключа / кривая').select_option('ECDSA P-384')
        page.get_by_label('Ключ действует до').fill('2099-01-01')
        page.get_by_label('Имя в реестре при создании').fill('Ключ '+tag)
        downloads = []
        page.on('download', lambda item: downloads.append(item))
        with page.expect_download(lambda item: item.suggested_filename.endswith('.private.pem')):
            page.get_by_role('button', name='Создать и зарегистрировать').click()
        assert {item.suggested_filename for item in downloads} == {'Исходный-'+tag+'.public.pem','Исходный-'+tag+'.private.pem'}
        files = {item.suggested_filename.split('.')[-2]:item.path() for item in downloads}
        exported = subprocess.check_output(['openssl','pkey','-pubout','-outform','DER','-in',files['private']])
        loaded = subprocess.check_output(['openssl','pkey','-pubin','-pubout','-outform','DER','-in',files['public']])
        assert exported == loaded
        expect(page.get_by_role('status')).to_contain_text('Ключ зарегистрирован')
        screenshot('fig-17-generated-key')
        field = page.get_by_label('Файл открытого ключа')
        field.set_input_files({'name':'wrong.pem','mimeType':'application/octet-stream','buffer':files['private'].read_bytes()})
        page.get_by_role('button', name='Зарегистрировать', exact=True).click()
        expect(page.get_by_role('alert')).to_contain_text('PUBLIC KEY')
        row = page.get_by_role('row').filter(has_text='Ключ '+tag)
        expect(row).to_contain_text('Исходный-'+tag)
        expect(row).to_contain_text('ECDSA P-384')
        expect(row).to_contain_text('2099-01-01')
        expect(row.get_by_role('link',name='Скачать PEM')).to_be_visible()
        row.get_by_role('link',name='Скачать PEM').evaluate("a => a.closest('section').scrollIntoView()")
        page.locator('#key-registry').screenshot(path=args.output/'fig-18-public-key.png')
        theme = page.locator('html').get_attribute('data-theme')
        page.locator('#theme').click()
        page.reload()
        assert page.locator('html').get_attribute('data-theme') != theme
        screenshot('11-local-key')
        passphrase=secrets.token_urlsafe(24)
        page.get_by_label('Имя при создании').fill('Защищённый-'+tag)
        page.get_by_label('Защитить закрытый ключ паролем').check()
        page.get_by_label('Пароль для файла').fill(passphrase)
        downloads.clear()
        with page.expect_response(lambda r: r.url.endswith('/api/generated_key')) as registered:
            with page.expect_download(lambda d: d.suggested_filename.endswith('.p8')):
                page.get_by_role('button',name='Создать и зарегистрировать').click()
        assert registered.value.status==200 and registered.value.json()['key']['pos_verified'] is True
        assert passphrase not in registered.value.request.post_data
        expect(page.get_by_label('Пароль для файла')).to_have_value('')
        by_name={d.suggested_filename:d.path() for d in downloads}
        protected=by_name['Защищённый-'+tag+'.p8']
        public=by_name['Защищённый-'+tag+'.public.pem']
        cmd=['openssl','pkey','-in',protected,'-passin','stdin','-pubout','-outform','DER']
        assert subprocess.run(cmd,input=b'wrong\n',capture_output=True).returncode!=0
        clear_public=subprocess.run(cmd,input=(passphrase+'\n').encode(),capture_output=True,check=True).stdout
        assert clear_public==subprocess.check_output(['openssl','pkey','-pubin','-in',public,'-outform','DER'])
        screenshot('12-encrypted-export')
        print('PASS: Web Crypto PoP, both PEM downloads, encrypted PKCS#8 and independent OpenSSL verification',flush=True)
        assert page.goto('/api/reports').status == 403
        browser.close()
        print('Проверка в Chromium пройдена. PNG сохранены в', args.output)


if __name__ == '__main__':
    main()
