// SPDX-License-Identifier: AGPL-3.0-only

const STORAGE_KEY = 'intsdl.settings.v1';

const defaults = {
  theme: 'dark',
  backdrop: 'solid',
  accent: '#4cc2ff',
  density: 'comfy',
  rail: 'left',
  radius: 8,
  font: 14,
  motion: true,
  notify: false,
  splits: 16,
  dir: '.ints-dl\\ints.dl.downloads',
};

const settings = { ...defaults, ...readSettings() };

function readSettings() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
  } catch {
    return {};
  }
}

function saveSettings() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
}

/* ================= 任务模型 ================= */

/* 任务全部来自宿主（Volt Dispatcher）的 task.update 事件，前端不再造数据。 */
const tasks = [];
let seq = 100;

const HOST_STATE = {
  0: 'queued', 1: 'running', 2: 'running', 3: 'paused',
  4: 'merging', 5: 'done', 6: 'failed', 7: 'canceled',
};

function applyHostUpdate(data) {
  const task = tasks.find((item) => item.id === data.id);
  if (!task) return;

  const state = HOST_STATE[data.state];
  if (state) task.state = state;
  if (typeof data.done === 'number') task.done = data.done;
  if (typeof data.total === 'number' && data.total > 0) task.total = data.total;
  if (typeof data.speed === 'number') task.speed = data.speed;
  if (data.engine) task.engine = data.engine;
  if (data.message) task.error = data.message;
  if (task.state === 'done') {
    task.total = task.total || task.done;
    task.speed = 0;
  }
  if (view.route === 'downloads') render();
}

/* ================= 视图状态 ================= */

const view = {
  route: 'downloads',
  filter: 'all',
  engine: 'auto',
  query: '',
};

const el = {
  shell: document.getElementById('shell'),
  title: document.getElementById('page-title'),
  sub: document.getElementById('page-sub'),
  list: document.getElementById('task-list'),
  empty: document.getElementById('empty'),
  viewDownloads: document.getElementById('view-downloads'),
  viewSettings: document.getElementById('view-settings'),
  counts: {
    all: document.getElementById('count-all'),
    running: document.getElementById('count-running'),
    done: document.getElementById('count-done'),
    failed: document.getElementById('count-failed'),
  },
  search: document.getElementById('search'),
};

/* ================= 格式化 ================= */

function bytes(value) {
  if (!value) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let index = 0;
  let size = value;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${size >= 100 ? size.toFixed(0) : size.toFixed(1)} ${units[index]}`;
}

function percent(task) {
  if (task.state === 'done') return 100;
  if (!task.total) return 0;
  return Math.min(100, Math.round((task.done / task.total) * 100));
}

function eta(task) {
  if (!task.total || !task.speed || task.state !== 'running') return '';
  const remain = Math.max(0, task.total - task.done);
  const seconds = Math.round(remain / task.speed);
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}

const stateText = {
  running: '下载中', paused: '已暂停', done: '已完成', failed: '失败', queued: '排队中',
  merging: '校验中', canceled: '已取消',
};

/* ================= 渲染 ================= */

function filtered() {
  return tasks.filter((task) => {
    if (view.filter === 'running' && !(task.state === 'running' || task.state === 'queued')) return false;
    if (view.filter === 'done' && task.state !== 'done') return false;
    if (view.filter === 'failed' && task.state !== 'failed') return false;
    if (view.engine !== 'auto' && task.engine !== view.engine) return false;
    if (view.query && !task.name.toLowerCase().includes(view.query.toLowerCase())) return false;
    return true;
  });
}

function metaMarkup(task) {
  const parts = [`<span>${bytes(task.done)} / ${bytes(task.total)}</span>`];
  if (task.state === 'running') {
    parts.push(`<span>${bytes(task.speed)}/s</span>`);
    if (eta(task)) parts.push(`<span>剩余 ${eta(task)}</span>`);
  }
  if (task.state === 'failed') parts.push(`<span>${task.error || '出错'}</span>`);
  if (task.state === 'paused') parts.push('<span>已暂停</span>');
  return parts.join('');
}

function taskMarkup(task) {
  const pct = percent(task);
  const running = task.state === 'running';
  const done = task.state === 'done';
  const failed = task.state === 'failed';
  const pauseLabel = task.state === 'paused' ? '继续' : '暂停';
  const pauseIcon = task.state === 'paused'
    ? '<path d="M5 3l7 5-7 5z" fill="currentColor"/>'
    : '<rect x="4" y="3" width="3" height="10" fill="currentColor"/><rect x="9" y="3" width="3" height="10" fill="currentColor"/>';

  const meta = metaMarkup(task);

  const pauseButton = task.state === 'done' ? '' : `
        <button class="icon-btn" data-act="pause" title="${pauseLabel}" aria-label="${pauseLabel}">
          <svg viewBox="0 0 16 16" width="14" height="14">${pauseIcon}</svg>
        </button>`;

  return `
    <div class="task" data-id="${task.id}">
      <div class="task-icon">${task.kind || 'FILE'}</div>
      <div class="task-body">
        <div class="task-head">
          <span class="task-name" title="${task.name}">${task.name}</span>
          <span class="task-badge">${task.engine}</span>
        </div>
        <div class="task-meta" data-sig="${meta}">${meta}</div>
        <div class="progress ${running ? 'is-running' : ''} ${done ? 'is-done' : ''} ${failed ? 'is-failed' : ''}"
             role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100">
          <div class="progress-fill" style="width:${pct}%"></div>
        </div>
      </div>
      <div class="task-figures">
        <span class="task-percent">${pct}%</span>
        <span>${stateText[task.state] || task.state}</span>
      </div>
      <div class="task-actions">
        ${pauseButton}
        <button class="icon-btn" data-act="reveal" title="打开所在文件夹" aria-label="打开所在文件夹">
          <svg viewBox="0 0 16 16" width="14" height="14"><path d="M2 4.5h4l1.4 1.6H14v6.4H2z" fill="none" stroke="currentColor" stroke-width="1.2"/></svg>
        </button>
      </div>
    </div>`;
}

function updateCard(node, task) {
  if (!node) return;

  const pct = percent(task);
  const progress = node.querySelector('.progress');
  const fill = node.querySelector('.progress-fill');
  if (fill) fill.style.width = `${pct}%`;
  if (progress) {
    progress.classList.toggle('is-running', task.state === 'running');
    progress.classList.toggle('is-done', task.state === 'done');
    progress.classList.toggle('is-failed', task.state === 'failed');
    progress.setAttribute('aria-valuenow', pct);
  }

  const percentNode = node.querySelector('.task-percent');
  if (percentNode) percentNode.textContent = `${pct}%`;

  const metaNode = node.querySelector('.task-meta');
  const meta = metaMarkup(task);
  if (metaNode && metaNode.dataset.sig !== meta) {
    metaNode.innerHTML = meta;
    metaNode.dataset.sig = meta;
  }
}

function render() {
  const visible = filtered();
  const signature = visible
    .map((task) => `${task.id}|${task.state}|${task.kind}|${task.name}|${task.engine}`)
    .join('~');

  if (el.list.dataset.sig !== signature) {
    el.list.innerHTML = visible.map(taskMarkup).join('');
    el.list.dataset.sig = signature;
  } else {
    visible.forEach((task, index) => updateCard(el.list.children[index], task));
  }

  el.empty.hidden = visible.length > 0;

  el.counts.all.textContent = tasks.length;
  el.counts.running.textContent = tasks.filter((t) => t.state === 'running' || t.state === 'queued').length;
  el.counts.done.textContent = tasks.filter((t) => t.state === 'done').length;
  el.counts.failed.textContent = tasks.filter((t) => t.state === 'failed').length;

  const titles = {
    all: ['全部任务', 'Volt 调度核心 · 多引擎可切换'],
    running: ['下载中', '实时速率与剩余时间'],
    done: ['已完成', '校验通过的任务'],
    failed: ['失败', '需要重试的任务'],
  };
  const key = view.route === 'settings' ? null : view.filter;
  if (key && titles[key]) {
    el.title.textContent = titles[key][0];
    el.sub.textContent = titles[key][1];
  }
}

/* ================= 导航 ================= */

document.querySelectorAll('.nav-item').forEach((button) => {
  button.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach((item) => item.classList.remove('is-active'));
    button.classList.add('is-active');

    if (button.dataset.view === 'settings') {
      view.route = 'settings';
      el.viewDownloads.hidden = true;
      el.viewSettings.hidden = false;
      el.title.textContent = '设置';
      el.sub.textContent = '外观、布局与行为偏好';
      document.querySelector('.topbar-actions').hidden = true;
    } else {
      view.route = 'downloads';
      view.filter = button.dataset.filter;
      el.viewDownloads.hidden = false;
      el.viewSettings.hidden = true;
      document.querySelector('.topbar-actions').hidden = false;
      render();
    }
  });
});

document.querySelectorAll('.seg[data-engine]').forEach((button) => {
  button.addEventListener('click', () => {
    document.querySelectorAll('.seg[data-engine]').forEach((item) => item.classList.remove('is-active'));
    button.classList.add('is-active');
    view.engine = button.dataset.engine;
    render();
  });
});

el.search.addEventListener('input', () => {
  view.query = el.search.value.trim();
  render();
});

document.getElementById('btn-pause-all').addEventListener('click', () => {
  tasks.forEach((task) => {
    if (task.state === 'running' || task.state === 'queued') send({ type: 'task.pause', id: task.id });
  });
});

document.getElementById('btn-resume-all').addEventListener('click', () => {
  tasks.forEach((task) => {
    if (task.state === 'paused' || task.state === 'failed') send({ type: 'task.resume', id: task.id });
  });
});

/* 单个任务操作 */
el.list.addEventListener('click', (event) => {
  const button = event.target.closest('.icon-btn');
  if (!button) return;

  const card = button.closest('.task');
  const task = tasks.find((item) => item.id === card.dataset.id);
  if (!task) return;

  if (button.dataset.act === 'pause') {
    if (task.state === 'paused') {
      send({ type: 'task.resume', id: task.id });
    } else if (task.state === 'running' || task.state === 'queued') {
      send({ type: 'task.pause', id: task.id });
    }
  }

  if (button.dataset.act === 'reveal') {
    send({ type: 'task.reveal', dir: task.dir, name: task.name });
    toast(`已请求打开：${task.dir}`);
  }
});

/* ================= 设置面板 ================= */

let micaSupported = true;

function applySettings() {
  const root = document.documentElement;

  let theme = settings.theme;
  if (theme === 'system') {
    theme = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  /* 本机 WebView2 合成面无法透出桌面，材质暂时只保留纯色 */
  const backdrop = 'solid';
  root.dataset.theme = theme;
  root.dataset.backdrop = backdrop;
  root.dataset.density = settings.density;
  root.dataset.motion = settings.motion ? 'on' : 'off';
  el.shell.dataset.rail = settings.rail;

  root.style.setProperty('--accent', settings.accent);
  root.style.setProperty('--radius-card', `${settings.radius}px`);
  root.style.setProperty('--radius-control', `${Math.min(4, Math.max(2, Math.round(settings.radius / 2)))}px`);
  root.style.setProperty('--font-size', `${settings.font}px`);

  document.getElementById('radius-value').textContent = settings.radius;
  document.getElementById('font-value').textContent = settings.font;
  document.getElementById('splits-value').textContent = settings.splits;
  document.getElementById('settings-dir').textContent = settings.dir;

  document.querySelectorAll('#set-theme .seg').forEach((item) => {
    item.classList.toggle('is-active', item.dataset.value === settings.theme);
  });
  document.querySelectorAll('#set-backdrop .seg').forEach((item) => {
    item.classList.toggle('is-active', item.dataset.value === 'solid');
    if (item.dataset.value !== 'solid') {
      item.disabled = true;
      item.title = '暂时只支持纯色背景';
    }
  });
  document.querySelectorAll('#set-density .seg').forEach((item) => {
    item.classList.toggle('is-active', item.dataset.value === settings.density);
  });
  document.querySelectorAll('#set-rail .seg').forEach((item) => {
    item.classList.toggle('is-active', item.dataset.value === settings.rail);
  });
  document.querySelectorAll('#swatches .swatch').forEach((item) => {
    item.classList.toggle('is-active', item.dataset.color === settings.accent);
  });

  const motionSwitch = document.getElementById('set-motion');
  motionSwitch.classList.toggle('is-on', settings.motion);
  motionSwitch.setAttribute('aria-checked', String(settings.motion));

  const notifySwitch = document.getElementById('set-notify');
  notifySwitch.classList.toggle('is-on', settings.notify);
  notifySwitch.setAttribute('aria-checked', String(settings.notify));

  document.getElementById('accent-custom').value = settings.accent;

  send({ type: 'ui.shell', theme, backdrop });
  saveSettings();
}

function bindSegmented(id, key) {
  document.getElementById(id).addEventListener('click', (event) => {
    const button = event.target.closest('.seg');
    if (!button) return;
    settings[key] = button.dataset.value;
    applySettings();
    render();
  });
}

bindSegmented('set-theme', 'theme');
bindSegmented('set-backdrop', 'backdrop');
bindSegmented('set-density', 'density');
bindSegmented('set-rail', 'rail');

document.getElementById('swatches').addEventListener('click', (event) => {
  const swatch = event.target.closest('.swatch');
  if (!swatch || !swatch.dataset.color) return;
  settings.accent = swatch.dataset.color;
  applySettings();
});

document.getElementById('accent-custom').addEventListener('input', (event) => {
  settings.accent = event.target.value;
  applySettings();
});

document.getElementById('set-radius').addEventListener('input', (event) => {
  settings.radius = Number(event.target.value);
  applySettings();
});

document.getElementById('set-font').addEventListener('input', (event) => {
  settings.font = Number(event.target.value);
  applySettings();
});

document.getElementById('set-motion').addEventListener('click', () => {
  settings.motion = !settings.motion;
  applySettings();
});

document.getElementById('set-notify').addEventListener('click', () => {
  settings.notify = !settings.notify;
  applySettings();
});

document.getElementById('set-splits').addEventListener('click', (event) => {
  const button = event.target.closest('.step');
  if (!button) return;
  const delta = Number(button.dataset.delta);
  settings.splits = Math.min(64, Math.max(1, settings.splits + delta));
  applySettings();
});

document.getElementById('btn-open-dir').addEventListener('click', () => {
  send({ type: 'shell.openDir', dir: settings.dir });
  toast(`已请求打开：${settings.dir}`);
});

/* ================= 自绘下拉 ================= */

function comboSet(root, value) {
  if (root && root._comboSet) root._comboSet(value);
}

function initCombo(root) {
  const trigger = root.querySelector('.combo-trigger');
  const menu = root.querySelector('.combo-menu');
  const text = root.querySelector('.combo-text');
  const options = () => Array.from(menu.querySelectorAll('.combo-option'));
  let hover = -1;

  function paint(value) {
    root.dataset.value = value;
    options().forEach((option) => {
      const selected = option.dataset.value === value;
      option.classList.toggle('is-selected', selected);
      option.setAttribute('aria-selected', String(selected));
      if (selected) text.textContent = option.querySelector('span').textContent;
    });
  }

  function highlight(index) {
    const items = options();
    hover = Math.max(0, Math.min(items.length - 1, index));
    items.forEach((item, i) => item.classList.toggle('is-hover', i === hover));
    items[hover].scrollIntoView({ block: 'nearest' });
  }

  function placeMenu() {
    const rect = trigger.getBoundingClientRect();
    menu.style.width = `${rect.width}px`;
    menu.style.left = `${rect.left}px`;
    const height = Math.min(menu.scrollHeight, 320);
    const below = window.innerHeight - rect.bottom - 8;
    menu.style.top = below >= height ? `${rect.bottom + 4}px` : `${Math.max(8, rect.top - height - 4)}px`;
  }

  function open() {
    if (!menu.hidden) return;
    menu.hidden = false;
    placeMenu();
    root.classList.add('is-open');
    trigger.setAttribute('aria-expanded', 'true');
    const selected = options().findIndex((option) => option.dataset.value === root.dataset.value);
    highlight(selected < 0 ? 0 : selected);
  }

  function close() {
    if (menu.hidden) return;
    menu.hidden = true;
    root.classList.remove('is-open');
    trigger.setAttribute('aria-expanded', 'false');
    options().forEach((option) => option.classList.remove('is-hover'));
  }

  function select(value) {
    paint(value);
    close();
    trigger.focus();
  }

  root._comboSet = paint;
  root._comboOpen = open;
  paint(root.dataset.value || options()[0]?.dataset.value || '');

  trigger.addEventListener('click', () => (menu.hidden ? open() : close()));
  trigger.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      if (menu.hidden) open();
      else if (event.key === 'ArrowDown') highlight(hover + 1);
      else if (event.key === 'ArrowUp') highlight(hover - 1);
      else select(options()[hover].dataset.value);
    } else if (event.key === 'Escape' && !menu.hidden) {
      event.preventDefault();
      close();
    }
  });

  menu.addEventListener('click', (event) => {
    const option = event.target.closest('.combo-option');
    if (option) select(option.dataset.value);
  });
  menu.addEventListener('mousemove', (event) => {
    const option = event.target.closest('.combo-option');
    if (!option) return;
    highlight(options().indexOf(option));
  });

  document.addEventListener('pointerdown', (event) => {
    if (menu.hidden) return;
    if (!root.contains(event.target) && !menu.contains(event.target)) close();
  }, true);
  window.addEventListener('resize', () => {
    if (!menu.hidden) placeMenu();
  });
}

document.querySelectorAll('[data-combo], .combo').forEach(initCombo);

/* ================= 新建任务 ================= */

const dialog = document.getElementById('dialog-new');

function openDialog() {
  document.getElementById('new-dir').value = settings.dir;
  document.getElementById('new-splits').value = settings.splits;
  comboSet(document.getElementById('new-engine'), view.engine === 'auto' ? 'auto' : view.engine);
  dialog.showModal();
}

document.getElementById('btn-new').addEventListener('click', openDialog);
document.getElementById('btn-empty-new').addEventListener('click', openDialog);

function guessName(url) {
  if (url.startsWith('magnet:')) return `磁力任务 ${seq}`;
  if (url.startsWith('ed2k://')) {
    const match = url.match(/\|file\|([^|]+)/);
    return match ? decodeURIComponent(match[1]) : `ed2k 任务 ${seq}`;
  }
  const clean = url.split('#')[0].split('?')[0];
  const name = clean.split('/').filter(Boolean).pop() || `任务 ${seq}`;
  return decodeURIComponent(name);
}

function guessKind(name) {
  const ext = (name.split('.').pop() || '').toUpperCase();
  return ext.length <= 4 ? ext : 'FILE';
}

document.getElementById('new-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const url = document.getElementById('new-url').value.trim();
  if (!url) return;

  const engine = document.getElementById('new-engine').dataset.value;
  const dir = document.getElementById('new-dir').value.trim() || settings.dir;
  const splits = Number(document.getElementById('new-splits').value) || settings.splits;

  seq += 1;
  const name = guessName(url);
  const id = `job-${Date.now()}-${seq}`;
  tasks.unshift({
    id,
    name,
    engine: engine === 'auto' ? 'auto' : engine,
    dir,
    total: 0,
    done: 0,
    speed: 0,
    state: 'queued',
    kind: guessKind(name),
  });

  dialog.close();
  el.search.value = '';
  view.query = '';
  view.filter = 'all';
  document.querySelectorAll('.nav-item').forEach((item) => {
    item.classList.toggle('is-active', item.dataset.filter === 'all');
  });
  render();
  send({ type: 'task.add', id, url, name, engine, dir, splits });
  toast('任务已提交给引擎');
});

/* ================= 提示与桥接 ================= */

let toastTimer = 0;
function toast(text) {
  let node = document.getElementById('toast');
  if (!node) {
    node = document.createElement('div');
    node.id = 'toast';
    node.className = 'toast';
    document.body.appendChild(node);
    const style = document.createElement('style');
    style.textContent = `
      .toast {
        position: fixed; left: 50%; bottom: 22px;
        transform: translateX(-50%);
        padding: 9px 16px;
        border-radius: 6px;
        border: 1px solid var(--stroke-1);
        background: var(--layer);
        box-shadow: var(--shadow-flyout);
        font-size: 12.5px; color: var(--text-1);
        pointer-events: none;
        opacity: 0; translate: 0 6px;
        transition: opacity 200ms cubic-bezier(.16,1,.3,1), translate 200ms cubic-bezier(.16,1,.3,1);
        z-index: 60;
      }
      .toast.is-on { opacity: 1; translate: 0 0; }
    `;
    document.head.appendChild(style);
  }
  node.textContent = text;
  node.classList.add('is-on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove('is-on'), 2200);
}

function send(message) {
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.postMessage(message);
  }
}

if (window.chrome && window.chrome.webview) {
  window.chrome.webview.addEventListener('message', (event) => {
    const data = event.data || {};

    if (data.type === 'host.hello') {
      document.getElementById('rail-status').textContent = 'WebView2 已连接';
      if (data.downloads) settings.dir = data.downloads;
      applySettings();
      return;
    }

    if (data.type === 'task.queued') {
      const task = tasks.find((item) => item.id === data.id);
      if (task) {
        task.engine = data.engine || task.engine;
        task.state = 'queued';
        render();
      }
      return;
    }

    if (data.type === 'task.update') {
      applyHostUpdate(data);
      return;
    }

    if (data.type === 'task.op') {
      if (!data.ok) toast('这个引擎不支持该操作');
      return;
    }

    if (data.type === 'task.error') {
      const task = tasks.find((item) => item.id === data.id);
      if (task) {
        task.state = 'failed';
        task.error = data.message || '提交失败';
        render();
      }
      toast(data.message || '提交失败');
      return;
    }
  });
  send({ type: 'ui.ready' });
}

/* 进度完全由引擎事件驱动，这里不再模拟推进 */

/* 系统主题变化 */
window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
  if (settings.theme === 'system') applySettings();
});

applySettings();
render();

if (location.hash === '#settings') {
  document.querySelector('.nav-item[data-view="settings"]').click();
}
