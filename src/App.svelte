<script>
  import { onMount, onDestroy } from 'svelte';
  import { invoke } from '@tauri-apps/api/tauri';
  import { listen } from '@tauri-apps/api/event';

  let syscalls = [];
  let isMonitoring = false;
  let unlisten = null;
  let statsInterval = null;
  let bufferStats = {
    current_size: 0,
    max_size: 10000,
    overflow_count: 0,
    total_received: 0,
    total_sent: 0
  };
  let showWarning = false;
  let blockEtcPasswd = false;

  async function startMonitoring() {
    try {
      await invoke('start_monitoring');
      isMonitoring = true;
      startStatsPolling();
    } catch (error) {
      console.error('Failed to start monitoring:', error);
    }
  }

  async function stopMonitoring() {
    try {
      await invoke('stop_monitoring');
      isMonitoring = false;
      stopStatsPolling();
    } catch (error) {
      console.error('Failed to stop monitoring:', error);
    }
  }

  function clearList() {
    syscalls = [];
  }

  function startStatsPolling() {
    stopStatsPolling();
    statsInterval = setInterval(async () => {
      try {
        const stats = await invoke('get_buffer_stats');
        bufferStats = stats;
        showWarning = stats.overflow_count > 0;
      } catch (error) {
        console.error('Failed to get buffer stats:', error);
      }
    }, 500);
  }

  function stopStatsPolling() {
    if (statsInterval) {
      clearInterval(statsInterval);
      statsInterval = null;
    }
  }

  async function toggleBlockEtcPasswd() {
    try {
      await invoke('set_block_etc_passwd', { enabled: !blockEtcPasswd });
      blockEtcPasswd = !blockEtcPasswd;
    } catch (error) {
      console.error('Failed to toggle block rule:', error);
    }
  }

  onMount(async () => {
    try {
      blockEtcPasswd = await invoke('get_block_etc_passwd');
    } catch (e) {}
    
    unlisten = await listen('syscall-event', (event) => {
      syscalls = [event.payload, ...syscalls].slice(0, 100);
    });
  });

  onDestroy(() => {
    if (unlisten) {
      unlisten();
    }
    stopStatsPolling();
  });

  $: bufferUsage = (bufferStats.current_size / bufferStats.max_size * 100).toFixed(1);
</script>

<main>
  <div class="container">
    <header>
      <h1>Linux Security Tool</h1>
      <p>实时监控系统调用 - 带削峰环形缓冲区</p>
    </header>

    <div class="controls">
      {#if !isMonitoring}
        <button class="btn start" on:click={startMonitoring}>
          开始监控
        </button>
      {:else}
        <button class="btn stop" on:click={stopMonitoring}>
          停止监控
        </button>
      {/if}
      <button class="btn clear" on:click={clearList}>
        清空列表
      </button>
    </div>

    <div class="rules-panel">
      <h3>拦截规则</h3>
      <div class="rule-item">
        <label class="checkbox-label">
          <input 
            type="checkbox" 
            bind:checked={blockEtcPasswd} 
            on:change={toggleBlockEtcPasswd}
            disabled={!isMonitoring}
          />
          <span class="checkmark"></span>
          <span class="rule-text">禁止访问 /etc/passwd</span>
          {#if !isMonitoring}
            <span class="hint">(需启动监控后生效)</span>
          {/if}
        </label>
      </div>
    </div>

    {#if showWarning}
      <div class="warning-banner">
        ⚠️ 检测到缓冲区溢出！已丢弃 {bufferStats.overflow_count} 个事件。系统负载过高或缓冲区容量不足。
      </div>
    {/if}

    <div class="stats">
      <div class="stat-item">
        <span class="label">捕获事件:</span>
        <span class="value">{syscalls.length}</span>
      </div>
      <div class="stat-item">
        <span class="label">状态:</span>
        <span class="value status" class:active={isMonitoring}>
          {isMonitoring ? '监控中' : '已停止'}
        </span>
      </div>
    </div>

    <div class="buffer-stats">
      <h3>缓冲区状态</h3>
      <div class="buffer-grid">
        <div class="buffer-stat-card">
          <div class="stat-label">缓冲区使用</div>
          <div class="progress-bar">
            <div class="progress-fill" style="width: {bufferUsage}%" class:warning={bufferStats.current_size > bufferStats.max_size * 0.8}></div>
          </div>
          <div class="stat-value">{bufferStats.current_size} / {bufferStats.max_size} ({bufferUsage}%)</div>
        </div>
        <div class="buffer-stat-card">
          <div class="stat-label">已接收</div>
          <div class="stat-value large">{bufferStats.total_received}</div>
        </div>
        <div class="buffer-stat-card">
          <div class="stat-label">已发送</div>
          <div class="stat-value large">{bufferStats.total_sent}</div>
        </div>
        <div class="buffer-stat-card" class:has-overflow={bufferStats.overflow_count > 0}>
          <div class="stat-label">溢出次数</div>
          <div class="stat-value large">{bufferStats.overflow_count}</div>
        </div>
      </div>
    </div>

    <div class="table-container">
      <table>
        <thead>
          <tr>
            <th>时间</th>
            <th>PID</th>
            <th>进程名</th>
            <th>系统调用</th>
            <th>状态</th>
            <th>详情</th>
          </tr>
        </thead>
        <tbody>
          {#each syscalls as sc (sc.timestamp)}
            <tr class="row" class:execve={sc.syscall === 'execve'} class:openat={sc.syscall === 'openat'} class:blocked={sc.blocked}>
              <td>{new Date(sc.timestamp).toLocaleTimeString()}</td>
              <td>{sc.pid}</td>
              <td>{sc.comm}</td>
              <td class="syscall">{sc.syscall}</td>
              <td class="status-col">
                {#if sc.blocked}
                  <span class="blocked-badge">🚫 已拦截</span>
                {:else}
                  <span class="allowed-badge">✓ 允许</span>
                {/if}
              </td>
              <td class="details">{sc.details || '-'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>
</main>

<style>
  .container {
    max-width: 1200px;
    margin: 0 auto;
    padding: 20px;
  }

  header {
    text-align: center;
    margin-bottom: 30px;
  }

  h1 {
    font-size: 2rem;
    color: #1a1a2e;
    margin-bottom: 5px;
  }

  header p {
    color: #666;
  }

  .controls {
    display: flex;
    gap: 10px;
    margin-bottom: 20px;
  }

  .btn {
    padding: 10px 20px;
    border: none;
    border-radius: 6px;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.2s;
  }

  .btn.start {
    background: #4CAF50;
    color: white;
  }

  .btn.start:hover {
    background: #45a049;
  }

  .btn.stop {
    background: #f44336;
    color: white;
  }

  .btn.stop:hover {
    background: #da190b;
  }

  .btn.clear {
    background: #2196F3;
    color: white;
  }

  .btn.clear:hover {
    background: #0b7dda;
  }

  .stats {
    display: flex;
    gap: 30px;
    margin-bottom: 20px;
    padding: 15px;
    background: #f5f5f5;
    border-radius: 8px;
  }

  .stat-item {
    display: flex;
    gap: 10px;
    align-items: center;
  }

  .label {
    font-weight: 600;
    color: #555;
  }

  .value {
    font-size: 18px;
    font-weight: 700;
    color: #1a1a2e;
  }

  .status.active {
    color: #4CAF50;
  }

  .rules-panel {
    background: #f8f9fa;
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 20px;
  }

  .rules-panel h3 {
    margin: 0 0 15px 0;
    color: #333;
    font-size: 16px;
  }

  .rule-item {
    display: flex;
    align-items: center;
  }

  .checkbox-label {
    display: flex;
    align-items: center;
    cursor: pointer;
    user-select: none;
    position: relative;
    padding-left: 35px;
  }

  .checkbox-label input {
    position: absolute;
    opacity: 0;
    cursor: pointer;
    height: 0;
    width: 0;
  }

  .checkmark {
    position: absolute;
    left: 0;
    height: 22px;
    width: 22px;
    background-color: #fff;
    border: 2px solid #ddd;
    border-radius: 4px;
    transition: all 0.2s;
  }

  .checkbox-label:hover input ~ .checkmark {
    border-color: #2196F3;
  }

  .checkbox-label input:checked ~ .checkmark {
    background-color: #2196F3;
    border-color: #2196F3;
  }

  .checkmark:after {
    content: "";
    position: absolute;
    display: none;
  }

  .checkbox-label input:checked ~ .checkmark:after {
    display: block;
  }

  .checkbox-label .checkmark:after {
    left: 7px;
    top: 3px;
    width: 5px;
    height: 10px;
    border: solid white;
    border-width: 0 2px 2px 0;
    transform: rotate(45deg);
  }

  .checkbox-label input:disabled ~ .checkmark {
    background-color: #e0e0e0;
    border-color: #ccc;
    cursor: not-allowed;
  }

  .rule-text {
    font-weight: 500;
    color: #333;
    margin-right: 10px;
  }

  .hint {
    font-size: 12px;
    color: #999;
  }

  .warning-banner {
    background: #fff3cd;
    border: 1px solid #ffc107;
    color: #856404;
    padding: 12px 20px;
    border-radius: 6px;
    margin-bottom: 20px;
    font-weight: 500;
    animation: pulse 2s infinite;
  }

  @keyframes pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.8; }
  }

  .buffer-stats {
    background: #f8f9fa;
    border-radius: 8px;
    padding: 20px;
    margin-bottom: 20px;
  }

  .buffer-stats h3 {
    margin: 0 0 15px 0;
    color: #333;
    font-size: 16px;
  }

  .buffer-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 15px;
  }

  .buffer-stat-card {
    background: white;
    padding: 15px;
    border-radius: 8px;
    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
  }

  .buffer-stat-card.has-overflow {
    border: 2px solid #dc3545;
    background: #fff5f5;
  }

  .stat-label {
    font-size: 13px;
    color: #666;
    margin-bottom: 8px;
  }

  .stat-value {
    font-size: 14px;
    font-weight: 600;
    color: #333;
  }

  .stat-value.large {
    font-size: 24px;
  }

  .progress-bar {
    width: 100%;
    height: 10px;
    background: #e0e0e0;
    border-radius: 5px;
    overflow: hidden;
    margin: 8px 0;
  }

  .progress-fill {
    height: 100%;
    background: linear-gradient(90deg, #4CAF50, #8BC34A);
    transition: width 0.3s ease;
    border-radius: 5px;
  }

  .progress-fill.warning {
    background: linear-gradient(90deg, #ff9800, #f44336);
  }

  .table-container {
    overflow-x: auto;
    border-radius: 8px;
    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
  }

  table {
    width: 100%;
    border-collapse: collapse;
    background: white;
  }

  th {
    background: #1a1a2e;
    color: white;
    padding: 12px 15px;
    text-align: left;
    font-weight: 600;
  }

  td {
    padding: 10px 15px;
    border-bottom: 1px solid #eee;
  }

  .row:hover {
    background: #f9f9f9;
  }

  .syscall {
    font-family: monospace;
    font-weight: 600;
  }

  .row.execve .syscall {
    color: #9c27b0;
  }

  .row.openat .syscall {
    color: #ff9800;
  }

  .row.blocked {
    background-color: #fff5f5;
  }

  .row.blocked:hover {
    background-color: #ffe0e0;
  }

  .status-col {
    text-align: center;
  }

  .blocked-badge {
    background-color: #dc3545;
    color: white;
    padding: 4px 10px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: 600;
    display: inline-block;
  }

  .allowed-badge {
    background-color: #28a745;
    color: white;
    padding: 4px 10px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: 600;
    display: inline-block;
  }

  .details {
    max-width: 300px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
