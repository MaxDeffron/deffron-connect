import { useI18n } from '../i18n';
import type { Profile } from '../types/api';
import { IconChevronDown, IconTrash } from './Icons';

interface Props {
  profile: Profile;
  order: string[];
  onChange: (order: string[]) => void;
}

function validTags(tags: string[]) {
  return new Set(tags.filter(tag => tag?.trim() && tag !== 'auto'));
}

export function PriorityList({ profile, order: saved, onChange }: Props) {
  const { t } = useI18n();
  const order = [...validTags(saved)];
  const tags = validTags((profile.nodes ?? []).map(node => node.tag));
  const listed = new Set(order);
  const remaining = [...tags].filter(tag => !listed.has(tag));

  function move(index: number, dest: number) {
    const next = [...order];
    [next[index], next[dest]] = [next[dest], next[index]];
    onChange(next);
  }

  return (
    <div className="priority-list">
      <div className="between">
        <strong className="priority-name" title={profile.name}>{profile.name}</strong>
        <select className="select" aria-label={t('Добавить сервер в список')} value=""
          disabled={!remaining.length} onChange={e => onChange([...order, e.target.value])}>
          <option value="" disabled>{remaining.length ? t('Добавить сервер…') : t('Все серверы добавлены')}</option>
          {remaining.map(tag => <option key={tag} value={tag}>{tag}</option>)}
        </select>
      </div>
      {order.length ? (
        <ol aria-label={t('Резервные серверы')}>
          {order.map((tag, index) => (
            <li key={tag} className="row">
              <span className="text-muted mono">{index + 1}.</span>
              <span className="priority-name" title={tag}>{tag}</span>
              {!tags.has(tag) && <span className="badge badge-warning">{t('Нет в профиле')}</span>}
              <button className="btn btn-sm" disabled={index === 0}
                aria-label={t('Переместить «{server}» выше', { server: tag })} onClick={() => move(index, index - 1)}>
                <IconChevronDown size={13} />
              </button>
              <button className="btn btn-sm" disabled={index === order.length - 1}
                aria-label={t('Переместить «{server}» ниже', { server: tag })} onClick={() => move(index, index + 1)}>
                <IconChevronDown size={13} />
              </button>
              <button className="btn btn-sm btn-ghost"
                aria-label={t('Убрать «{server}» из списка', { server: tag })} onClick={() => onChange(order.filter(item => item !== tag))}>
                <IconTrash size={13} />
              </button>
            </li>
          ))}
        </ol>
      ) : <div className="text-muted">{t('Список пуст. Автоматической смены сервера не будет.')}</div>}
    </div>
  );
}
