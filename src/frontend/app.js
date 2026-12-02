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

let seq = 100;

const tasks = [
  {
    id: 't1', name: 'Visual Studio Code 1.96 x64', engine: 'aria2',
    dir: '.ints-dl\\ints.dl.downloads', total: 96_400_000, done: 71_300_000,
    speed: 4_900_000, state: 'running', kind: 'EXE',
  },
  {
    id: 't2', name: 'ubuntu-24.04.1-desktop-amd64.iso', engine: 'hydra',
    dir: 'D:\\Images', total: 6_200_000_000, done: 2_145_000_000,
    speed: 11_800_000, state: 'running', kind: 'ISO',
  },
  {
    id: 't3', name: 'Blender 4.3 素材包.torrent', engine: 'gobt',
    dir: '.ints-dl\\ints.dl.downloads', total: 1_820_000_000, done: 204_000_000,
    speed: 2_600_000, state: 'running', kind: 'BT',
  },
  {
    id: 't4', name: '纪录片.蓝色星球.S01E03.mkv', engine: 'zoe',
    dir: 'D:\\Media', total: 1_450_000_000, done: 1_450_000_000,
    speed: 0, state: 'done', kind: 'MKV',
  },
  {
    id: 't5', name: 'dotnet-sdk-9.0.100-win-x64.zip', engine: 'gdl',
    dir: '.ints-dl\\ints.dl.downloads', total: 212_000_000, done: 8_400_000,
    speed: 0, state: 'failed', kind: 'ZIP', error: '403 Forbidden',
  },
  {
    id: 't6', name: 'Linux.ISO.2024.ED2K', engine: 'ed2k',
    dir: 'D:\\Images', total: 4_100_000_000, done: 0,
    speed: 0, state: 'paused', kind: 'ED2K',
  },
  {
    id: 't7', name: 'Vim 源码快照.tar.gz', engine: 'got',
    dir: '.ints-dl\\ints.dl.downloads', total: 14_800_000, done: 14_800_000,
    speed: 0, state: 'done', kind: 'TGZ',
  },
];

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
    if (task.state === 'running' || task.state === 'queued') task.state = 'paused';
  });
  render();
});

document.getElementById('btn-resume-all').addEventListener('click', () => {
  tasks.forEach((task) => {
    if (task.state === 'paused' || task.state === 'failed') {
      task.state = 'running';
      task.speed = task.speed || 900_000;
    }
  });
  render();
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
      task.state = 'running';
      task.speed = task.speed || 900_000;
    } else if (task.state === 'running' || task.state === 'queued') {
      task.state = 'paused';
    }
    render();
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

/* ================= 新建任务 ================= */

const dialog = document.getElementById('dialog-new');

function openDialog() {
  document.getElementById('new-dir').value = settings.dir;
  document.getElementById('new-splits').value = settings.splits;
  document.getElementById('new-engine').value = view.engine === 'auto' ? 'auto' : view.engine;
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

  const engine = document.getElementById('new-engine').value;
  const dir = document.getElementById('new-dir').value.trim() || settings.dir;
  const splits = Number(document.getElementById('new-splits').value) || settings.splits;

  seq += 1;
  const name = guessName(url);
  tasks.unshift({
    id: `t${seq}`,
    name,
    engine: engine === 'auto' ? 'aria2' : engine,
    dir,
    total: 48_000_000,
    done: 0,
    speed: 1_800_000,
    state: 'running',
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
  send({ type: 'task.add', url, engine, dir, splits });
  toast('任务已加入队列');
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
      applySettings();
    }
  });
  send({ type: 'ui.ready' });
}

/* ================= 进度模拟 ================= */

setInterval(() => {
  let dirty = false;
  tasks.forEach((task) => {
    if (task.state !== 'running') return;
    const step = Math.round(task.speed * 0.7);
    task.done = Math.min(task.total, task.done + step);
    if (task.done >= task.total) {
      task.state = 'done';
      task.speed = 0;
    }
    dirty = true;
  });
  if (dirty && view.route === 'downloads') render();
}, 700);

/* 系统主题变化 */
window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
  if (settings.theme === 'system') applySettings();
});

applySettings();
render();
send({ type: 'ui.ready' });

if (location.hash === '#settings') {
  document.querySelector('.nav-item[data-view="settings"]').click();
}
