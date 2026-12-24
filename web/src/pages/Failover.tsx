import {
  Accordion, Alert, Badge, Button, Card, Group, Menu, Modal, MultiSelect, NumberInput, ScrollArea, Select, Skeleton, Stack,
  Switch, Table, Text, Textarea, TextInput, Tooltip,
} from '@mantine/core';
import {
  IconAlertTriangle, IconArrowRight, IconDownload, IconPencil, IconPlayerPause, IconPlus, IconRefresh, IconReplace, IconSettings,
} from '@tabler/icons-react';
import { useMemo, useState } from 'react';
import {
  api, queryClient, useFailover, useIsAdmin, useProbes,
  type BanPoint, type BanState, type BanVerdict, type FailoverEvent, type FailoverNode, type FailoverPool, type FailoverSettings, type FailoverView,
} from '../api';
import { Empty, Section } from '../components/Cards';
import { confirmThen, useGuardedClose } from '../components/guards';
import { notifyError, notifyOk, PageHeader, QueryError } from '../components/Misc';
import { ago, clock, flag } from '../format';
import { useCommon, useLang, useT } from '../i18n';

const L = {
  ru: {
    title: 'Запасные IP', subtitle: 'Когда IP ноды забанен в РФ, в её хостах Remnawave сам ставится следующий IP из списка, который проходит',
    settings: 'Настройки', paused: 'Автозамена на паузе: адреса не проверяются, хосты не меняются',
    no_panel: 'Remnawave не подключён', no_panel_hint: 'Укажите адрес панели и токен: Настройки → Remnawave.',
    panel_error: 'Панель не отдаёт хосты, автозамена не работает', rights: 'Токену нужны права на хосты: чтение и изменение.',
    no_points: 'Нет точек для проверки из РФ', no_points_hint: 'Поставьте агент дома или добавьте мобильный прокси (страна «Россия»), либо выберите точки в настройках раздела.',
    points: 'Проверяют:', point_off: 'не на связи', all_off: 'Ни одна точка сейчас не на связи: баны не видны',
    set_up: 'Указать IP', more_nodes: 'Без запасных IP', no_nodes: 'В панели нет нод', off: 'выключено', running: 'идёт проверка…', check_now: 'Проверить сейчас', check_started: 'Проверка запущена',
    n_no_node: 'Этой ноды больше нет в Remnawave', n_disabled: 'Нода выключена в Remnawave: не проверяется', n_no_check: 'Не понять, какой порт проверять (UDP проверить нельзя). Укажите порт в настройках ноды.',
    n_no_points: 'Нет ни одной рабочей точки в РФ: проверить нечем', n_unused: 'Ни в одном хосте нет IP из этого списка, менять нечего. В хосте должен стоять IP из списка, а не домен.',
    node_lost: 'панель потеряла ноду', checks_as: 'Как проверяем: порт и SNI берутся из хостов ноды',
    ip: 'IP', where: 'Где стоит', verdict: 'Из РФ', last: 'Проверка', spare: 'запасной', host_off: '{0} (выключен)', since: 'с {0}',
    v_open: 'Проходит', v_banned: 'Забанен', v_partial: 'Частично', v_down: 'Лежит', v_unknown: 'Нет данных',
    s_open: 'проходит', s_blackhole: 'нет TCP: бан IP', s_refused: 'порт закрыт (RST)', s_dpi: 'TCP есть, рукопожатие режется (DPI)',
    s_freeze: 'данные замерли (заморозка)', s_error: 'ошибка', s_unsupported: 'агент без нужной проверки, обновите', s_unknown: 'точка не ответила, голос не считается',
    put: 'Поставить', put_instead: 'Вместо {0}', put_title: 'Поменять IP в хостах?', put_body: '{0} → {1}. Хосты: {2}. Клиенты перейдут на новый IP после обновления подписки.', put_ok: 'Готово. Хосты: {0}',
    put_part: 'Часть хостов не изменилась: {0}',
    // pool form
    p_title: 'IP ноды {0}', p_enabled: 'Менять IP автоматически', p_enabled_hint: 'Выключено: адреса не проверяются и не меняются',
    p_ips: 'Все IP, к которым могут подключаться клиенты', p_ips_hint: 'По одному в строке, вместе с текущим. Замена берётся по порядку: следующий после забаненного, который проходит.',
    p_take: 'Взять из Remnawave', p_take_none: 'В Remnawave у ноды нет подходящих IP', p_check: 'Чем проверять', p_mode: 'Проверка', m_auto: 'Как в хостах', m_tls: 'TLS + данные', m_connect: 'Только TCP',
    p_mode_hint: '«TLS + данные» видит и бан IP, и обрыв DPI; «Только TCP» видит лишь бан IP', p_port: 'Порт', p_port_hint: 'Пусто: из хоста', p_sni: 'SNI', p_sni_hint: 'Пусто: из хоста или инбаунда',
    p_listen: 'Проверьте, что инбаунд ноды слушает на всех этих IP: иначе запасные будут «забанены» всегда.',
    // settings form
    st_title: 'Настройки автозамены', st_paused: 'Пауза', st_probes: 'Точки, которые проверяют', st_probes_hint: 'Пусто: все точки со страной «Россия», кроме самих нод',
    st_ban: 'Когда IP считается забаненным', b_majority: 'не проходит больше чем у половины точек', b_all: 'не проходит ни у одной точки', b_any: 'не проходит хотя бы у одной точки',
    st_every: 'Проверять текущие IP', st_spare: 'Проверять запасные IP', st_confirm: 'Перепроверить бан через', st_control: 'Сайт для проверки самих точек',
    st_control_hint: 'Если точка не видит ни IP, ни этот сайт, у неё пропал интернет, и её голос не считается. Лучше HTTPS-сайт с портом 443: через прокси простое подключение ничего не доказывает', every: 'каждые {0}',
    // history
    history: 'Что происходило', when: 'Когда', node: 'Нода', event: 'Событие',
    e_switched: 'Заменён', e_manual: 'Заменён вручную', e_stuck: 'Забанен, замены нет', e_down: 'Похоже, лежит сервер', e_failed: 'Панель не приняла замену',
    e_recovered: 'Снова проходит', e_spares_out: 'Все запасные забанены', e_panel: 'Панель не отдаёт хосты',
  },
  en: {
    title: 'Spare IPs', subtitle: 'When a node\'s IP is banned in Russia, the next IP of its list that gets through is put into its Remnawave hosts',
    settings: 'Settings', paused: 'Failover is paused: nothing is checked and no host changes',
    no_panel: 'Remnawave is not connected', no_panel_hint: 'Set the panel address and token: Settings → Remnawave.',
    panel_error: 'The panel does not list its hosts, failover is not working', rights: 'The token needs the rights to list and update hosts.',
    no_points: 'No points to check from Russia', no_points_hint: 'Install an agent at home or add a mobile proxy (country Russia), or choose the points in this page\'s settings.',
    points: 'Checked from:', point_off: 'not connected', all_off: 'No point is connected now: bans go unseen',
    set_up: 'Set IPs', more_nodes: 'Without spare IPs', no_nodes: 'The panel has no nodes', off: 'off', running: 'checking…', check_now: 'Check now', check_started: 'The check has started',
    n_no_node: 'This node is gone from Remnawave', n_disabled: 'The node is disabled in Remnawave: not checked', n_no_check: 'No telling which port to check (UDP cannot be checked). Set the port in the node\'s settings.',
    n_no_points: 'No working point in Russia: nothing to check with', n_unused: 'No host carries an IP of this list, so there is nothing to replace. A host must have an IP of the list, not a domain.',
    node_lost: 'lost by the panel', checks_as: 'How it is checked: the port and SNI come from the node\'s hosts',
    ip: 'IP', where: 'Used in', verdict: 'From Russia', last: 'Checked', spare: 'spare', host_off: '{0} (disabled)', since: 'since {0}',
    v_open: 'Gets through', v_banned: 'Banned', v_partial: 'Partly', v_down: 'Down', v_unknown: 'No data',
    s_open: 'gets through', s_blackhole: 'no TCP: IP ban', s_refused: 'port closed (RST)', s_dpi: 'TCP up, handshake cut (DPI)',
    s_freeze: 'data froze', s_error: 'error', s_unsupported: 'the agent lacks this check, update it', s_unknown: 'the point did not answer, its vote does not count',
    put: 'Use', put_instead: 'Instead of {0}', put_title: 'Change the IP in the hosts?', put_body: '{0} → {1}. Hosts: {2}. Clients move to the new IP when they update the subscription.', put_ok: 'Done. Hosts: {0}',
    put_part: 'Some hosts did not change: {0}',
    p_title: 'IPs of {0}', p_enabled: 'Replace IPs automatically', p_enabled_hint: 'Off: the addresses are neither checked nor changed',
    p_ips: 'Every IP clients may connect to', p_ips_hint: 'One per line, the current one included. The replacement is the next one after the banned IP that gets through.',
    p_take: 'Take from Remnawave', p_take_none: 'Remnawave has no suitable IPs for the node', p_check: 'What to check with', p_mode: 'Check', m_auto: 'As in the hosts', m_tls: 'TLS + data', m_connect: 'TCP only',
    p_mode_hint: '“TLS + data” sees both an IP ban and a DPI cut; “TCP only” sees just an IP ban', p_port: 'Port', p_port_hint: 'Empty: from the host', p_sni: 'SNI', p_sni_hint: 'Empty: from the host or inbound',
    p_listen: 'Make sure the node\'s inbound listens on all of these IPs, or the spares will always look banned.',
    st_title: 'Failover settings', st_paused: 'Paused', st_probes: 'Points that check', st_probes_hint: 'Empty: every point with the country Russia, except the nodes themselves',
    st_ban: 'When an IP counts as banned', b_majority: 'fails from more than half of the points', b_all: 'fails from every point', b_any: 'fails from at least one point',
    st_every: 'Check the IPs in use', st_spare: 'Check the spare IPs', st_confirm: 'Check a ban again after', st_control: 'A site to check the points themselves',
    st_control_hint: 'A point that sees neither the IPs nor this site has lost its internet, and its vote does not count. Better an HTTPS site on port 443: through a proxy a bare connection proves nothing', every: 'every {0}',
    history: 'What happened', when: 'When', node: 'Node', event: 'Event',
    e_switched: 'Replaced', e_manual: 'Replaced by hand', e_stuck: 'Banned, no replacement', e_down: 'The server seems down', e_failed: 'The panel refused the change',
    e_recovered: 'Gets through again', e_spares_out: 'Every spare is banned', e_panel: 'The panel does not list hosts',
  },
};
type T = ReturnType<typeof useT<typeof L['ru']>>;

const verdictColor: Record<BanVerdict, string> = { open: 'teal', banned: 'red', partial: 'yellow', down: 'gray', unknown: 'gray' };
const stateColor: Record<BanState, string> = {
  open: 'teal', blackhole: 'red', dpi: 'orange', freeze: 'yellow', refused: 'gray', error: 'grape', unsupported: 'gray', unknown: 'gray',
};
const eventColor: Record<FailoverEvent['kind'], string> = {
  switched: 'blue', manual: 'gray', stuck: 'red', down: 'gray', failed: 'orange', recovered: 'teal', spares_out: 'yellow', panel: 'orange',
};
const noClip = { root: { flexShrink: 0, overflow: 'visible' }, label: { overflow: 'visible' } } as const;
const refresh = () => queryClient.invalidateQueries({ queryKey: ['failover'] });
const isIP = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || (s.includes(':') && /^[0-9a-f:.]+$/i.test(s));
const ipLines = (s: string) => s.split(/[\s,;]+/).filter(Boolean);

/** panelIPs are the node's addresses on the panel that clients may use: marked so, else all but those marked for something else. */
function panelIPs(n: FailoverNode): string[] {
  const marked = n.panel_ips.filter((x) => x.status === 'INBOUND' || x.status === 'RESERVE').sort((a, b) => a.status.localeCompare(b.status));
  const rest = n.panel_ips.filter((x) => !['BLOCKED', 'DEPRECATED', 'MANAGEMENT', 'OUTBOUND', 'MONITORING', 'TRANSIT'].includes(x.status));
  const own = isIP(n.address) ? [n.address] : [];
  return [...new Set([...own, ...(marked.length ? marked : rest).map((x) => x.ip)])];
}

function Point({ p, t }: { p: BanPoint; t: T }) {
  const lines = [t(`s_${p.state}` as 's_open'), p.ms && p.state === 'open' ? `${Math.round(p.ms)} ms` : '', p.error ?? '', p.since ? t('since', clock(p.since, true)) : ''].filter(Boolean);
  return (
    <Tooltip multiline maw={360} label={<Stack gap={0}>{lines.map((l, i) => <Text key={i} size="xs">{l}</Text>)}</Stack>}>
      <Badge variant="dot" color={stateColor[p.state]} size="sm" styles={noClip} style={{ cursor: 'default', textTransform: 'none' }}>{p.name || p.probe}</Badge>
    </Tooltip>
  );
}

function PoolModal({ node, onClose }: { node: FailoverNode; onClose: () => void }) {
  const t = useT(L);
  const c = useCommon();
  const first: FailoverPool = node.pool ?? { node: node.uuid, enabled: true, ips: [] };
  const [v, setV] = useState(first);
  const [text, setText] = useState(first.ips.join('\n'));
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<FailoverPool>) => setV((o) => ({ ...o, ...p }));
  const dirty = JSON.stringify(v) !== JSON.stringify(first) || text !== first.ips.join('\n');
  const { requestClose, modalProps } = useGuardedClose(dirty && !busy, onClose);
  const take = () => {
    const found = panelIPs(node);
    if (!found.length) return notifyError(new Error(t('p_take_none')));
    setText([...new Set([...ipLines(text), ...found])].join('\n'));
  };
  const save = async () => {
    setBusy(true);
    try {
      // The settings are one document: change this node in the newest one.
      const { settings } = await api<FailoverView>('GET', '/api/v1/failover');
      const ips = ipLines(text);
      const pools = settings.pools.filter((p) => p.node !== node.uuid);
      if (ips.length) pools.push({ ...v, ips });
      await api('PUT', '/api/v1/failover', { ...settings, pools });
      await refresh();
      notifyOk(c('saved'));
      onClose();
    } catch (e) {
      notifyError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal opened {...modalProps} size="lg" title={<Text fw={650}>{t('p_title', node.name || node.uuid)}</Text>}>
      <Stack gap="md">
        <Switch label={t('p_enabled')} description={t('p_enabled_hint')} checked={v.enabled} onChange={(e) => set({ enabled: e.currentTarget.checked })} />
        <Textarea label={t('p_ips')} description={t('p_ips_hint')} autosize minRows={4} maxRows={16} placeholder={'203.0.113.10\n203.0.113.11'} value={text}
          onChange={(e) => setText(e.currentTarget.value)} styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }} />
        <Group justify="space-between" align="flex-start" wrap="nowrap" gap="md">
          <Text size="xs" c="dimmed">{t('p_listen')}</Text>
          <Button size="xs" variant="light" leftSection={<IconDownload size={14} />} onClick={take} style={{ flexShrink: 0 }}>{t('p_take')}</Button>
        </Group>
        <Accordion variant="contained" defaultValue={v.mode || v.port || v.sni || node.note === 'no_check' ? 'check' : null}>
          <Accordion.Item value="check">
            <Accordion.Control>{t('p_check')}</Accordion.Control>
            <Accordion.Panel>
              <Stack gap="sm">
                <Select label={t('p_mode')} description={t('p_mode_hint')} allowDeselect={false} value={v.mode ?? 'auto'} onChange={(x) => set({ mode: x === 'tls' || x === 'connect' ? x : undefined })}
                  data={(['auto', 'tls', 'connect'] as const).map((m) => ({ value: m, label: t(`m_${m}`) }))} />
                <Group grow align="flex-start">
                  <NumberInput label={t('p_port')} description={t('p_port_hint')} min={1} max={65535} placeholder={node.check ? String(node.check.port) : '443'} value={v.port ?? ''}
                    onChange={(x) => set({ port: typeof x === 'number' ? x : undefined })} />
                  <TextInput label={t('p_sni')} description={t('p_sni_hint')} placeholder={node.check?.sni} value={v.sni ?? ''} onChange={(e) => set({ sni: e.currentTarget.value || undefined })} />
                </Group>
              </Stack>
            </Accordion.Panel>
          </Accordion.Item>
        </Accordion>
        <Group justify="flex-end">
          <Button variant="default" onClick={requestClose}>{c('cancel')}</Button>
          <Button loading={busy} onClick={save} disabled={!node.pool && !ipLines(text).length}>{c('save')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function SettingsModal({ initial, onClose }: { initial: FailoverSettings; onClose: () => void }) {
  const t = useT(L);
  const c = useCommon();
  const pr = useProbes();
  const probes = useMemo(() => (pr.data?.probes ?? []).map((p) => ({ value: p.id, label: `${p.name}${p.region ? ` · ${p.region}` : ''}${p.online ? '' : ' (offline)'}` })), [pr.data]);
  const [s, setS] = useState(initial);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<FailoverSettings>) => setS((o) => ({ ...o, ...p }));
  const { requestClose, modalProps } = useGuardedClose(JSON.stringify(s) !== JSON.stringify(initial) && !busy, onClose);
  const save = async () => {
    setBusy(true);
    try {
      const { settings } = await api<FailoverView>('GET', '/api/v1/failover');
      await api('PUT', '/api/v1/failover', { ...s, pools: settings.pools });
      await refresh();
      notifyOk(c('saved'));
      onClose();
    } catch (e) {
      notifyError(e);
    } finally {
      setBusy(false);
    }
  };
  const every = (cur: string, list: string[]) => [...new Set([...list, cur])].map((d) => ({ value: d, label: t('every', d) }));
  return (
    <Modal opened {...modalProps} size="lg" title={<Text fw={650}>{t('st_title')}</Text>}>
      <Stack gap="md">
        <Switch label={t('st_paused')} checked={!!s.paused} onChange={(e) => set({ paused: e.currentTarget.checked })} />
        <MultiSelect label={t('st_probes')} description={t('st_probes_hint')} data={probes} value={s.probes ?? []} onChange={(x) => set({ probes: x })} searchable clearable />
        <Select label={t('st_ban')} allowDeselect={false} value={s.ban_at || 'majority'} onChange={(x) => set({ ban_at: (x ?? 'majority') as FailoverSettings['ban_at'] })}
          data={(['majority', 'all', 'any'] as const).map((b) => ({ value: b, label: t(`b_${b}`) }))} />
        <Group grow align="flex-start">
          <Select label={t('st_every')} allowDeselect={false} value={s.every || '5m'} data={every(s.every || '5m', ['2m', '5m', '10m', '15m', '30m'])} onChange={(x) => set({ every: x ?? undefined })} />
          <Select label={t('st_spare')} allowDeselect={false} value={s.spare_every || '30m'} data={every(s.spare_every || '30m', ['10m', '30m', '1h', '3h', '6h'])} onChange={(x) => set({ spare_every: x ?? undefined })} />
        </Group>
        <Group grow align="flex-end">
          <TextInput label={t('st_confirm')} placeholder="1m" value={s.confirm_after ?? ''} onChange={(e) => set({ confirm_after: e.currentTarget.value || undefined })} />
          <TextInput label={t('st_control')} placeholder="ya.ru:443" value={s.control ?? ''} onChange={(e) => set({ control: e.currentTarget.value || undefined })} />
        </Group>
        <Text size="xs" c="dimmed">{t('st_control_hint')}</Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={requestClose}>{c('cancel')}</Button>
          <Button loading={busy} onClick={save}>{c('save')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function NodeCard({ n, admin, onEdit }: { n: FailoverNode; admin: boolean; onEdit: () => void }) {
  const t = useT(L);
  const c = useCommon();
  const { lang } = useLang();
  const used = n.ips.filter((x) => x.hosts.length > 0);
  const run = async () => {
    try {
      await api('POST', `/api/v1/failover/${encodeURIComponent(n.uuid)}/run`);
      notifyOk(t('check_started'));
      await refresh();
    } catch (e) {
      notifyError(e);
    }
  };
  const put = (from: FailoverNode['ips'][number], to: string) => confirmThen({
    title: t('put_title'), body: t('put_body', from.ip, to, from.hosts.map((h) => h.remark).join(', ')), confirm: t('put'), cancel: c('cancel'), danger: false,
    onConfirm: () => {
      void api<{ hosts: string[]; error?: string }>('POST', `/api/v1/failover/${encodeURIComponent(n.uuid)}/switch`, { from: from.ip, to })
        .then((r) => (r.error ? notifyError(new Error(t('put_part', r.error))) : notifyOk(t('put_ok', r.hosts.join(', ')))))
        .catch(notifyError).finally(() => void refresh());
    },
  });
  const note = n.note && (n.pool?.enabled || n.note === 'no_node') ? t(`n_${n.note}`) : '';
  return (
    <Card padding={0} style={{ opacity: n.pool?.enabled ? 1 : 0.7 }}>
      <Group justify="space-between" p="sm" gap="sm">
        <Group gap="xs" style={{ minWidth: 0 }}>
          <Text fw={650} style={{ overflowWrap: 'anywhere' }}>{n.country ? `${flag(n.country)} ` : ''}{n.name || n.uuid}</Text>
          {!n.pool?.enabled && <Badge variant="outline" color="gray" styles={noClip}>{t('off')}</Badge>}
          {n.note !== 'no_node' && !n.connected && !n.disabled && <Badge variant="light" color="orange" styles={noClip}>{t('node_lost')}</Badge>}
          {n.check && (
            <Tooltip label={t('checks_as')}>
              <Text size="xs" c="dimmed" ff="monospace">{n.check.mode === 'tls' ? 'TLS' : 'TCP'} :{n.check.port}{n.check.sni ? ` · ${n.check.sni}` : ''}</Text>
            </Tooltip>
          )}
        </Group>
        <Group gap="xs">
          {n.running && <Text size="xs" c="blue">{t('running')}</Text>}
          {admin && <Button size="xs" variant="default" leftSection={<IconRefresh size={14} />} onClick={run} disabled={n.running || n.note === 'no_node'}>{t('check_now')}</Button>}
          {admin && <Button size="xs" variant="default" leftSection={<IconPencil size={14} />} onClick={onEdit}>{c('edit')}</Button>}
        </Group>
      </Group>
      {note && <Alert color="yellow" radius={0} py="xs" icon={<IconAlertTriangle size={16} />}>{note}</Alert>}
      <ScrollArea>
        <Table verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>{t('ip')}</Table.Th><Table.Th>{t('where')}</Table.Th><Table.Th>{t('verdict')}</Table.Th><Table.Th>{t('last')}</Table.Th>{admin && <Table.Th w={110} />}
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {n.ips.map((x) => (
              <Table.Tr key={x.ip}>
                <Table.Td><Text ff="monospace" size="sm" fw={x.hosts.length ? 650 : 400}>{x.ip}</Text></Table.Td>
                <Table.Td>
                  {x.hosts.length ? (
                    <Group gap={4}>{x.hosts.map((h) => <Badge key={h.uuid} variant="light" color={h.disabled ? 'gray' : 'blue'} styles={noClip} style={{ textTransform: 'none' }}>{h.disabled ? t('host_off', h.remark) : h.remark}</Badge>)}</Group>
                  ) : <Text size="sm" c="dimmed">{t('spare')}</Text>}
                </Table.Td>
                <Table.Td>
                  <Group gap={6} wrap="nowrap">
                    <Badge styles={noClip} color={verdictColor[x.verdict]} variant={x.verdict === 'unknown' ? 'outline' : 'filled'}>{t(`v_${x.verdict}`)}</Badge>
                    {x.points.map((p) => <Point key={p.probe} p={p} t={t} />)}
                  </Group>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <Text size="xs">{x.last_run ? ago(x.last_run, lang) : '—'}</Text>
                  {x.since && x.verdict !== 'unknown' && <Text size="xs" c="dimmed">{t('since', clock(x.since, true))}</Text>}
                </Table.Td>
                {admin && (
                  <Table.Td>
                    {used.some((u) => u.ip !== x.ip) && (used.length === 1 ? (
                      <Button size="compact-xs" variant="subtle" leftSection={<IconReplace size={14} />} onClick={() => put(used[0], x.ip)}>{t('put')}</Button>
                    ) : (
                      <Menu position="bottom-end" withinPortal>
                        <Menu.Target><Button size="compact-xs" variant="subtle" leftSection={<IconReplace size={14} />}>{t('put')}</Button></Menu.Target>
                        <Menu.Dropdown>{used.filter((u) => u.ip !== x.ip).map((u) => <Menu.Item key={u.ip} onClick={() => put(u, x.ip)}>{t('put_instead', u.ip)}</Menu.Item>)}</Menu.Dropdown>
                      </Menu>
                    ))}
                  </Table.Td>
                )}
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </ScrollArea>
    </Card>
  );
}

function History({ events }: { events: FailoverEvent[] }) {
  const t = useT(L);
  return (
    <Section title={t('history')}>
      <Card padding={0}>
        <ScrollArea.Autosize mah={420}>
          <Table verticalSpacing="xs">
            <Table.Thead><Table.Tr><Table.Th>{t('when')}</Table.Th><Table.Th>{t('node')}</Table.Th><Table.Th>{t('event')}</Table.Th><Table.Th>{t('ip')}</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {events.map((e, i) => (
                <Table.Tr key={`${e.at}-${i}`}>
                  <Table.Td style={{ whiteSpace: 'nowrap' }}><Text size="sm">{clock(e.at, true)}</Text></Table.Td>
                  <Table.Td><Text size="sm">{e.name || e.node}</Text></Table.Td>
                  <Table.Td><Badge color={eventColor[e.kind]} variant="light" styles={noClip}>{t(`e_${e.kind}`)}</Badge></Table.Td>
                  <Table.Td>
                    <Group gap={6} wrap="nowrap">
                      {e.from && <Text size="sm" ff="monospace">{e.from}</Text>}
                      {e.to && <><IconArrowRight size={14} /><Text size="sm" ff="monospace">{e.to}</Text></>}
                    </Group>
                    {!!e.hosts?.length && <Text size="xs" c="dimmed">{e.hosts.join(', ')}</Text>}
                    {e.error && <Text size="xs" c="red" style={{ overflowWrap: 'anywhere' }}>{e.error}</Text>}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </ScrollArea.Autosize>
      </Card>
    </Section>
  );
}

export default function Failover() {
  const t = useT(L);
  const admin = useIsAdmin();
  const q = useFailover();
  const [edit, setEdit] = useState<FailoverNode | null>(null);
  const [settings, setSettings] = useState(false);
  if (q.error && !q.data) return <QueryError error={q.error} onRetry={() => q.refetch()} />;
  const v = q.data;
  const withPool = v?.nodes.filter((n) => n.pool) ?? [];
  const without = v?.nodes.filter((n) => !n.pool) ?? [];
  return (
    <>
      <PageHeader title={t('title')} subtitle={t('subtitle')} right={admin && v?.configured && (
        <Button variant="default" leftSection={<IconSettings size={16} />} onClick={() => setSettings(true)}>{t('settings')}</Button>
      )} />
      {!v ? <Skeleton h={240} /> : !v.configured ? <Empty icon={IconReplace} title={t('no_panel')}>{t('no_panel_hint')}</Empty> : (
        <Stack gap="md">
          {v.settings.paused && <Alert color="yellow" icon={<IconPlayerPause size={16} />}>{t('paused')}</Alert>}
          {v.error && (
            <Alert color="red" icon={<IconAlertTriangle size={16} />} title={t('panel_error')}>
              <Text size="sm" style={{ overflowWrap: 'anywhere' }}>{v.error}</Text>
              {/HTTP 40[13]/.test(v.error) && <Text size="sm">{t('rights')}</Text>}
            </Alert>
          )}
          {!v.points.length ? <Alert color="red" icon={<IconAlertTriangle size={16} />} title={t('no_points')}>{t('no_points_hint')}</Alert> : (
            <Group gap="xs">
              <Text size="sm" c="dimmed">{t('points')}</Text>
              {v.points.map((p) => (
                <Badge key={p.id} variant="dot" color={p.usable ? 'teal' : 'gray'} styles={noClip} style={{ textTransform: 'none' }}>{p.name}{p.usable ? '' : ` · ${t('point_off')}`}</Badge>
              ))}
              {v.points.every((p) => !p.usable) && <Text size="sm" c="red">{t('all_off')}</Text>}
            </Group>
          )}
          {!v.nodes.length && <Empty icon={IconReplace} title={t('no_nodes')} />}
          {withPool.map((n) => <NodeCard key={n.uuid} n={n} admin={admin} onEdit={() => setEdit(n)} />)}
          {without.length > 0 && (
            <Section title={t('more_nodes')}>
              <Card padding={0}>
                <Table verticalSpacing="xs">
                  <Table.Tbody>
                    {without.map((n) => (
                      <Table.Tr key={n.uuid}>
                        <Table.Td>
                          <Text size="sm" fw={600}>{n.country ? `${flag(n.country)} ` : ''}{n.name}</Text>
                          <Text size="xs" c="dimmed" ff="monospace">{n.address}</Text>
                        </Table.Td>
                        <Table.Td ta="right">{admin && <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => setEdit(n)}>{t('set_up')}</Button>}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Card>
            </Section>
          )}
          {v.history.length > 0 && <History events={v.history} />}
        </Stack>
      )}
      {edit && <PoolModal key={edit.uuid} node={edit} onClose={() => setEdit(null)} />}
      {settings && v && <SettingsModal initial={v.settings} onClose={() => setSettings(false)} />}
    </>
  );
}
