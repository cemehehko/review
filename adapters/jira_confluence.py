"""Read-only Jira and Confluence operations for the reviewer."""
import html.parser
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# Addresses and the directory with jira.key / confluence.key come from the environment;
# ca.pem in that directory is optional.
RUNTIME = Path(os.environ.get('DOCS_SECRETS_DIR', '.'))
JIRA = os.environ.get('JIRA_URL', 'https://jira.example.com').rstrip('/')
WIKI = os.environ.get('CONFLUENCE_URL', 'https://wiki.example.com').rstrip('/')
GITLAB_HOST = urllib.parse.urlsplit(os.environ.get('GITLAB_URL', 'https://gitlab.example.com')).netloc


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class PageText(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)


def get_json(base, path, query, secret):
    url = base + path
    if query:
        url += '?' + urllib.parse.urlencode(query)
    token = (RUNTIME / secret).read_text().strip()
    tls = ssl.create_default_context(cafile=str(ca) if (ca := RUNTIME / 'ca.pem').exists() else None)
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect,
                                         urllib.request.HTTPSHandler(context=tls))
    request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token,
                                                  'Accept': 'application/json'})
    with client.open(request, timeout=30) as response:
        data = response.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024:
        raise ValueError('Ответ превышает 4 МиБ')
    return json.loads(data)


def contract_links(description):
    ids, files = [], []
    for link in re.findall(r"https?://[^\s\]<>|]+", description):
        try:
            url = urllib.parse.urlsplit(link)
        except ValueError:
            continue
        if url.scheme == 'https' and url.netloc == GITLAB_HOST:
            blob = re.fullmatch(r'/([\w./-]+)/-/blob/([\w.-]+)/([\w./-]+)', url.path)
            line = re.fullmatch(r'L([1-9][0-9]{0,8})', url.fragment)
            if blob and line:
                project, ref, path = blob.groups()
                files.append({'project': project, 'ref': ref, 'path': path, 'line': int(line.group(1))})
        if (url.scheme, url.netloc, url.path) != ('https', urllib.parse.urlsplit(WIKI).netloc, '/pages/viewpage.action'):
            continue
        for page in urllib.parse.parse_qs(url.query).get('pageId', []):
            if re.fullmatch(r'[1-9][0-9]{0,18}', page) and page not in ids:
                ids.append(page)
    return ids, files


def read(tool, value):
    if not value.strip() or len(value.encode()) > 2048:
        raise ValueError('Пустой или слишком длинный аргумент')
    if tool == 'jira_search':
        data = get_json(JIRA, '/rest/api/2/search',
                        {'jql': value, 'maxResults': 10, 'fields': 'summary,status'}, 'jira.key')
        return [{'key': issue['key'], 'summary': issue['fields']['summary'],
                 'status': issue['fields']['status']['name']} for issue in data['issues']]
    if tool == 'jira_read':
        if not re.fullmatch(r'[A-Z][A-Z0-9_]*-[1-9][0-9]*', value):
            raise ValueError('Нужен ключ задачи Jira')
        data = get_json(JIRA, '/rest/api/2/issue/' + value,
                        {'fields': 'summary,status,description,issuelinks'}, 'jira.key')
        description = (data['fields']['description'] or '')[:16000]
        pages, files = contract_links(description)
        return {'key': data['key'], 'url': JIRA + '/browse/' + data['key'],
                'summary': data['fields']['summary'], 'status': data['fields']['status']['name'],
                'description': description, 'contract_pages': pages, 'code_links': files,
                'linked_issues': [issue['key'] for link in data['fields'].get('issuelinks', [])
                                  for side in ('inwardIssue', 'outwardIssue')
                                  for issue in [link.get(side) or {}] if issue.get('key')]}
    if tool == 'confluence_search':
        data = get_json(WIKI, '/rest/api/content/search',
                        {'cql': 'type = page AND (' + value + ')', 'limit': 10}, 'confluence.key')
        return [{'id': row['id'], 'title': row['title']} for row in data['results'] if row['type'] == 'page']
    if tool == 'confluence_read':
        if not re.fullmatch(r'[1-9][0-9]{0,18}', value):
            raise ValueError('Нужен числовой ID страницы Confluence')
        page = get_json(WIKI, '/rest/api/content/' + value, {'expand': 'body.storage'}, 'confluence.key')
        if page['type'] != 'page':
            raise ValueError('Этот ID не принадлежит странице')
        text = PageText()
        text.feed(page['body']['storage']['value'])
        return {'id': page['id'], 'title': page['title'], 'url': WIKI + '/pages/viewpage.action?pageId=' + value,
                'text': ' '.join(text.parts)[:20000]}
    raise ValueError('Неизвестный инструмент')


if __name__ == '__main__':
    try:
        print(json.dumps(read(*sys.argv[1:]), ensure_ascii=False))
    except urllib.error.HTTPError as error:
        sys.exit('Atlassian HTTP {}'.format(error.code))
    except ValueError as error:
        sys.exit(str(error) if type(error) is ValueError else 'Некорректный ответ Atlassian')
    except (OSError, KeyError, TypeError):
        sys.exit('Ошибка подключения или формата ответа Atlassian')
