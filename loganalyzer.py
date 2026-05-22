#!/usr/bin/env python3
import argparse
import re
import sys
import time
import os
from collections import defaultdict, Counter, deque
from datetime import datetime, timedelta
import html
import signal
import threading
from urllib.parse import unquote


class LogFormats:
    NGINX_COMBINED = r'^(?P<ip>\S+) - (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) (?P<protocol>[^"]+)" (?P<status>\d+) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"(?:\s+(?P<response_time>\S+))?)?'
    APACHE_COMMON = r'^(?P<ip>\S+) - (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) (?P<protocol>[^"]+)" (?P<status>\d+) (?P<size>\S+)'
    TIME_FORMATS = [
        '%d/%b/%Y:%H:%M:%S %z',
        '%d/%b/%Y:%H:%M:%S',
        '%Y-%m-%d %H:%M:%S',
        '%d/%b/%Y %H:%M:%S',
    ]


class LogParser:
    def __init__(self, format_pattern=None, format_type='nginx'):
        if format_pattern:
            self.pattern = re.compile(format_pattern)
        elif format_type == 'apache':
            self.pattern = re.compile(LogFormats.APACHE_COMMON)
        else:
            self.pattern = re.compile(LogFormats.NGINX_COMBINED)

    def parse_line(self, line):
        match = self.pattern.match(line.strip())
        if not match:
            return None
        data = match.groupdict()
        
        for key in ['status', 'size', 'response_time']:
            if key in data:
                if data[key] in ('-', None):
                    data[key] = None
                elif key == 'status':
                    try:
                        data[key] = int(data[key])
                    except (ValueError, TypeError):
                        data[key] = None
                elif key in ('size', 'response_time'):
                    try:
                        data[key] = float(data[key])
                    except (ValueError, TypeError):
                        data[key] = None
        
        if 'time' in data and data['time']:
            data['datetime'] = self._parse_time(data['time'])
        
        return data

    def _parse_time(self, time_str):
        for fmt in LogFormats.TIME_FORMATS:
            try:
                return datetime.strptime(time_str, fmt)
            except ValueError:
                continue
        return None


class LogAnalyzer:
    def __init__(self, parser, since=None, until=None, slow_threshold=1000):
        self.parser = parser
        self.since = since
        self.until = until
        self.slow_threshold = slow_threshold
        
        self.ip_counts = Counter()
        self.url_counts = Counter()
        self.ua_counts = Counter()
        self.status_counts = Counter()
        self.hourly_stats = defaultdict(lambda: {'count': 0, 'errors': 0})
        self.minute_stats = defaultdict(lambda: {'count': 0, 'errors': 0})
        self.slow_requests = []
        self.ip_time_windows = defaultdict(list)
        self.entries = []
        self.total_requests = 0
        self.error_requests = 0

    def process_line(self, line):
        data = self.parser.parse_line(line)
        if not data:
            return None
        
        dt = data.get('datetime')
        if dt:
            dt_naive = dt.replace(tzinfo=None) if dt.tzinfo else dt
            since_naive = self.since.replace(tzinfo=None) if self.since and self.since.tzinfo else self.since
            until_naive = self.until.replace(tzinfo=None) if self.until and self.until.tzinfo else self.until
            
            if since_naive and dt_naive < since_naive:
                return None
            if until_naive and dt_naive > until_naive:
                return None
        
        self._update_stats(data)
        return data

    def _update_stats(self, data):
        self.total_requests += 1
        
        ip = data.get('ip', '-')
        url = data.get('url', '-')
        ua = data.get('user_agent', '-')
        status = data.get('status', 0)
        response_time = data.get('response_time')
        dt = data.get('datetime')
        
        self.ip_counts[ip] += 1
        self.url_counts[url] += 1
        self.ua_counts[ua] += 1
        self.status_counts[status] += 1
        
        if status and status >= 400:
            self.error_requests += 1
        
        if dt:
            hour_key = dt.strftime('%Y-%m-%d %H:00')
            minute_key = dt.strftime('%Y-%m-%d %H:%M')
            self.hourly_stats[hour_key]['count'] += 1
            self.minute_stats[minute_key]['count'] += 1
            if status and status >= 400:
                self.hourly_stats[hour_key]['errors'] += 1
                self.minute_stats[minute_key]['errors'] += 1
            
            self.ip_time_windows[ip].append(dt)
        
        if response_time and response_time >= self.slow_threshold:
            self.slow_requests.append({
                'ip': ip,
                'url': url,
                'time': response_time,
                'datetime': dt
            })
        
        self.entries.append(data)

    def get_top(self, counter, n=10):
        return counter.most_common(n)

    def detect_ip_frequency(self, minutes=5, threshold=100):
        suspicious = []
        window = timedelta(minutes=minutes)
        
        for ip, times in self.ip_time_windows.items():
            if len(times) < threshold:
                continue
            times.sort()
            for i in range(len(times)):
                count = 1
                for j in range(i + 1, len(times)):
                    if times[j] - times[i] <= window:
                        count += 1
                    else:
                        break
                if count >= threshold:
                    suspicious.append({
                        'ip': ip,
                        'count': count,
                        'window_start': times[i],
                        'window_end': times[i] + window
                    })
                    break
        
        return suspicious

    def detect_error_spikes(self, window_minutes=5, threshold=1.5):
        spikes = []
        sorted_minutes = sorted(self.minute_stats.keys())
        
        for i in range(1, len(sorted_minutes)):
            curr = sorted_minutes[i]
            prev = sorted_minutes[i - 1]
            
            curr_data = self.minute_stats[curr]
            prev_data = self.minute_stats[prev]
            
            if prev_data['count'] == 0 or curr_data['count'] == 0:
                continue
            
            curr_rate = curr_data['errors'] / curr_data['count']
            prev_rate = prev_data['errors'] / prev_data['count']
            
            if prev_rate > 0 and curr_rate >= prev_rate * threshold:
                spikes.append({
                    'time': curr,
                    'current_rate': curr_rate * 100,
                    'previous_rate': prev_rate * 100,
                    'increase': (curr_rate - prev_rate) / prev_rate * 100,
                    'error_count': curr_data['errors'],
                    'total_count': curr_data['count']
                })
        
        return spikes

    def classify_ips(self):
        classes = {'A': Counter(), 'B': Counter(), 'C': Counter(), 'Other': Counter()}
        
        for ip, count in self.ip_counts.items():
            class_type = self._classify_ip(ip)
            classes[class_type][ip] = count
        
        return classes

    def _classify_ip(self, ip):
        try:
            parts = [int(x) for x in ip.split('.')]
            if len(parts) != 4:
                return 'Other'
            first = parts[0]
            if 1 <= first <= 126:
                return 'A'
            elif 128 <= first <= 191:
                return 'B'
            elif 192 <= first <= 223:
                return 'C'
            else:
                return 'Other'
        except (ValueError, AttributeError):
            return 'Other'


class HTMLReporter:
    def __init__(self, analyzer):
        self.analyzer = analyzer

    def generate(self, output_file, suspicious_ips=None, error_spikes=None):
        css = self._get_css()
        content = self._get_content(suspicious_ips, error_spikes)
        
        html_content = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>日志分析报告</title>
    <style>
{css}
    </style>
</head>
<body>
    <div class="container">
{content}
    </div>
</body>
</html>"""
        
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(html_content)

    def _get_css(self):
        return """
            * { margin: 0; padding: 0; box-sizing: border-box; }
            body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f7fa; color: #333; line-height: 1.6; }
            .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
            h1 { color: #2c3e50; margin-bottom: 30px; padding-bottom: 15px; border-bottom: 3px solid #3498db; }
            h2 { color: #34495e; margin: 30px 0 15px; padding-left: 10px; border-left: 4px solid #3498db; }
            .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 30px; }
            .summary-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); text-align: center; }
            .summary-card .number { font-size: 32px; font-weight: bold; color: #3498db; }
            .summary-card .label { color: #7f8c8d; font-size: 14px; margin-top: 5px; }
            .summary-card.error .number { color: #e74c3c; }
            table { width: 100%; border-collapse: collapse; margin-bottom: 20px; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
            th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #ecf0f1; }
            th { background: #34495e; color: white; font-weight: 600; }
            tr:hover { background: #f8f9fa; }
            tr:nth-child(even) { background: #f8f9fa; }
            .badge { display: inline-block; padding: 4px 10px; border-radius: 20px; font-size: 12px; font-weight: 500; }
            .badge-success { background: #d4edda; color: #155724; }
            .badge-warning { background: #fff3cd; color: #856404; }
            .badge-danger { background: #f8d7da; color: #721c24; }
            .badge-info { background: #d1ecf1; color: #0c5460; }
            .alert { padding: 15px; border-radius: 8px; margin-bottom: 20px; }
            .alert-warning { background: #fff3cd; border: 1px solid #ffeaa7; color: #856404; }
            .alert-danger { background: #f8d7da; border: 1px solid #f5c6cb; color: #721c24; }
            .progress { height: 8px; background: #ecf0f1; border-radius: 4px; overflow: hidden; }
            .progress-bar { height: 100%; background: #3498db; }
            .ip-class-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 20px; }
        """

    def _get_content(self, suspicious_ips, error_spikes):
        sections = []
        
        sections.append(self._summary_section())
        sections.append(self._top_table_section('TOP 10 IP地址', self.analyzer.get_top(self.analyzer.ip_counts, 10), ['IP地址', '请求数']))
        sections.append(self._top_table_section('TOP 10 URL', self.analyzer.get_top(self.analyzer.url_counts, 10), ['URL', '请求数']))
        sections.append(self._top_table_section('TOP 10 User-Agent', self.analyzer.get_top(self.analyzer.ua_counts, 10), ['User-Agent', '请求数']))
        sections.append(self._status_section())
        sections.append(self._time_stats_section())
        sections.append(self._slow_requests_section())
        sections.append(self._ip_class_section())
        sections.append(self._suspicious_ips_section(suspicious_ips))
        sections.append(self._error_spikes_section(error_spikes))
        
        return '\n'.join(sections)

    def _summary_section(self):
        error_rate = (self.analyzer.error_requests / self.analyzer.total_requests * 100) if self.analyzer.total_requests > 0 else 0
        return f"""
        <h1>📊 日志分析报告</h1>
        <div class="summary">
            <div class="summary-card">
                <div class="number">{self.analyzer.total_requests:,}</div>
                <div class="label">总请求数</div>
            </div>
            <div class="summary-card error">
                <div class="number">{self.analyzer.error_requests:,}</div>
                <div class="label">错误请求数</div>
            </div>
            <div class="summary-card">
                <div class="number">{error_rate:.2f}%</div>
                <div class="label">错误率</div>
            </div>
            <div class="summary-card">
                <div class="number">{len(self.analyzer.slow_requests)}</div>
                <div class="label">慢请求数</div>
            </div>
        </div>
        """

    def _top_table_section(self, title, items, headers):
        rows = []
        max_count = max((count for _, count in items), default=1)
        for i, (value, count) in enumerate(items, 1):
            percentage = (count / self.analyzer.total_requests * 100) if self.analyzer.total_requests > 0 else 0
            bar_width = (count / max_count) * 100
            rows.append(f"""
            <tr>
                <td>{i}</td>
                <td style="max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="{html.escape(str(value))}">{html.escape(str(value)[:60])}</td>
                <td>{count:,}</td>
                <td>{percentage:.2f}%</td>
                <td><div class="progress"><div class="progress-bar" style="width: {bar_width}%"></div></div></td>
            </tr>
            """)
        
        return f"""
        <h2>{title}</h2>
        <table>
            <thead>
                <tr>
                    <th style="width: 50px;">#</th>
                    <th>{headers[0]}</th>
                    <th style="width: 100px;">{headers[1]}</th>
                    <th style="width: 100px;">占比</th>
                    <th style="width: 150px;">分布</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """

    def _status_section(self):
        rows = []
        for status, count in sorted(self.analyzer.status_counts.items(), key=lambda x: -x[1]):
            badge_class = 'badge-success' if status and status < 400 else 'badge-warning' if status and status < 500 else 'badge-danger'
            rows.append(f"""
            <tr>
                <td><span class="badge {badge_class}">{status}</span></td>
                <td>{count:,}</td>
                <td>{count / self.analyzer.total_requests * 100:.2f}%</td>
            </tr>
            """)
        
        return f"""
        <h2>📈 状态码统计</h2>
        <table>
            <thead>
                <tr>
                    <th>状态码</th>
                    <th>数量</th>
                    <th>占比</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """

    def _time_stats_section(self):
        sorted_hours = sorted(self.analyzer.hourly_stats.items())[:24]
        rows = []
        max_count = max((v['count'] for _, v in sorted_hours), default=1)
        for hour, data in sorted_hours:
            error_rate = (data['errors'] / data['count'] * 100) if data['count'] > 0 else 0
            bar_width = (data['count'] / max_count) * 100
            rows.append(f"""
            <tr>
                <td>{hour}</td>
                <td>{data['count']:,}</td>
                <td>{data['errors']:,}</td>
                <td>{error_rate:.2f}%</td>
                <td><div class="progress"><div class="progress-bar" style="width: {bar_width}%"></div></div></td>
            </tr>
            """)
        
        return f"""
        <h2>⏰ 按小时统计</h2>
        <table>
            <thead>
                <tr>
                    <th>时间</th>
                    <th>请求数</th>
                    <th>错误数</th>
                    <th>错误率</th>
                    <th>流量</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """

    def _slow_requests_section(self):
        if not self.analyzer.slow_requests:
            return '<h2>🐢 慢请求分析</h2><p style="color: #7f8c8d; padding: 20px; background: white; border-radius: 8px;">没有发现慢请求</p>'
        
        rows = []
        sorted_slow = sorted(self.analyzer.slow_requests, key=lambda x: -x['time'])[:20]
        for i, req in enumerate(sorted_slow, 1):
            rows.append(f"""
            <tr>
                <td>{i}</td>
                <td>{req['ip']}</td>
                <td style="max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="{html.escape(str(req['url']))}">{html.escape(str(req['url'])[:50])}</td>
                <td><span class="badge badge-warning">{req['time']:.2f}ms</span></td>
                <td>{req['datetime']}</td>
            </tr>
            """)
        
        return f"""
        <h2>🐢 慢请求分析 TOP 20</h2>
        <table>
            <thead>
                <tr>
                    <th style="width: 50px;">#</th>
                    <th>IP地址</th>
                    <th>URL</th>
                    <th>响应时间</th>
                    <th>时间</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """

    def _ip_class_section(self):
        classes = self.analyzer.classify_ips()
        cards = []
        for class_name, counter in [('A', classes['A']), ('B', classes['B']), ('C', classes['C'])]:
            if counter:
                total = sum(counter.values())
                top_ip, top_count = counter.most_common(1)[0]
                cards.append(f"""
                <div class="summary-card">
                    <div class="number">{len(counter)}</div>
                    <div class="label">Class {class_name} 类 IP ({total:,} 请求)</div>
                    <div style="margin-top: 10px; font-size: 12px; color: #7f8c8d;">
                        最高: {top_ip} ({top_count:,})
                    </div>
                </div>
                """)
        
        return f"""
        <h2>🌐 IP地址分类</h2>
        <div class="ip-class-grid">
            {''.join(cards)}
        </div>
        """

    def _suspicious_ips_section(self, suspicious_ips):
        if not suspicious_ips:
            return '<h2>⚠️ 可疑IP检测</h2><p style="color: #27ae60; padding: 20px; background: white; border-radius: 8px;">未发现可疑IP</p>'
        
        rows = []
        for i, item in enumerate(suspicious_ips, 1):
            rows.append(f"""
            <tr>
                <td>{i}</td>
                <td><span class="badge badge-danger">{item['ip']}</span></td>
                <td>{item['count']:,}</td>
                <td>{item['window_start']}</td>
                <td>{item['window_end']}</td>
            </tr>
            """)
        
        return f"""
        <h2>⚠️ 可疑IP检测</h2>
        <div class="alert alert-danger">
            发现 {len(suspicious_ips)} 个可疑IP地址在短时间内发起大量请求
        </div>
        <table>
            <thead>
                <tr>
                    <th style="width: 50px;">#</th>
                    <th>IP地址</th>
                    <th>请求数</th>
                    <th>窗口开始</th>
                    <th>窗口结束</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """

    def _error_spikes_section(self, error_spikes):
        if not error_spikes:
            return '<h2>📉 错误率突增检测</h2><p style="color: #27ae60; padding: 20px; background: white; border-radius: 8px;">未发现错误率突增</p>'
        
        rows = []
        for i, spike in enumerate(error_spikes[:10], 1):
            rows.append(f"""
            <tr>
                <td>{i}</td>
                <td>{spike['time']}</td>
                <td>{spike['error_count']} / {spike['total_count']}</td>
                <td><span class="badge badge-danger">{spike['current_rate']:.2f}%</span></td>
                <td><span class="badge badge-warning">{spike['increase']:.1f}%</span></td>
            </tr>
            """)
        
        return f"""
        <h2>📉 错误率突增检测</h2>
        <div class="alert alert-warning">
            发现 {len(error_spikes)} 个时间点错误率突增超过50%
        </div>
        <table>
            <thead>
                <tr>
                    <th style="width: 50px;">#</th>
                    <th>时间</th>
                    <th>错误/总数</th>
                    <th>当前错误率</th>
                    <th>增幅</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>
        """


class LogFollower:
    def __init__(self, filename, analyzer, parser):
        self.filename = filename
        self.analyzer = analyzer
        self.parser = parser
        self.running = False
        self.last_print = time.time()

    def follow(self):
        self.running = True
        signal.signal(signal.SIGINT, self._signal_handler)
        
        print(f"开始监控文件: {self.filename} (Ctrl+C 停止)")
        print("-" * 80)
        
        try:
            with open(self.filename, 'r') as f:
                f.seek(0, 2)
                while self.running:
                    line = f.readline()
                    if not line:
                        time.sleep(0.1)
                        if time.time() - self.last_print > 5:
                            self._print_stats()
                            self.last_print = time.time()
                        continue
                    
                    data = self.analyzer.process_line(line)
                    if data:
                        self._print_line(data)
        except FileNotFoundError:
            print(f"错误: 文件 {self.filename} 不存在")
            sys.exit(1)

    def _print_line(self, data):
        status = data.get('status', '-')
        ip = data.get('ip', '-')
        method = data.get('method', '-')
        url = data.get('url', '-')
        
        color_code = '32'
        if status and status >= 500:
            color_code = '31'
        elif status and status >= 400:
            color_code = '33'
        
        print(f"\033[{color_code}m{ip} {status} {method} {url[:60]}\033[0m")

    def _print_stats(self):
        print(f"\n\033[36m--- 实时统计 (总请求: {self.analyzer.total_requests}) ---\033[0m")
        suspicious = self.analyzer.detect_ip_frequency()
        if suspicious:
            print(f"\033[31m⚠️  发现 {len(suspicious)} 个可疑IP\033[0m")

    def _signal_handler(self, signum, frame):
        print("\n\n停止监控...")
        self.running = False
        self._print_final_stats()

    def _print_final_stats(self):
        print("\n" + "=" * 80)
        print("最终统计结果")
        print("=" * 80)
        print(f"总请求数: {self.analyzer.total_requests}")
        print(f"错误请求: {self.analyzer.error_requests}")
        print(f"TOP 5 IP:")
        for ip, count in self.analyzer.get_top(self.analyzer.ip_counts, 5):
            print(f"  {ip}: {count}")


def parse_time_arg(time_str):
    if not time_str:
        return None
    
    for fmt in ['%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d']:
        try:
            return datetime.strptime(time_str, fmt)
        except ValueError:
            continue
    
    match = re.match(r'(\d+)(h|m|d) ago', time_str.lower())
    if match:
        num = int(match.group(1))
        unit = match.group(2)
        now = datetime.now()
        if unit == 'h':
            return now - timedelta(hours=num)
        elif unit == 'm':
            return now - timedelta(minutes=num)
        elif unit == 'd':
            return now - timedelta(days=num)
    
    return None


def main():
    parser = argparse.ArgumentParser(description='日志分析与异常检测工具')
    parser.add_argument('--file', required=True, help='日志文件路径')
    parser.add_argument('--format-type', choices=['nginx', 'apache'], default='nginx', help='日志格式类型')
    parser.add_argument('--format', help='自定义正则表达式格式')
    parser.add_argument('--top', type=int, default=10, help='TOP N 结果数量')
    parser.add_argument('--since', help='起始时间 (YYYY-MM-DD HH:MM:SS 或 Xh/Xm/Xd ago)')
    parser.add_argument('--until', help='结束时间')
    parser.add_argument('--slow-threshold', type=float, default=1000, help='慢请求阈值(毫秒)')
    parser.add_argument('--freq-minutes', type=int, default=5, help='IP频率检测时间窗口(分钟)')
    parser.add_argument('--freq-threshold', type=int, default=100, help='IP频率检测请求阈值')
    parser.add_argument('--spike-threshold', type=float, default=1.5, help='错误率突增阈值(倍数)')
    parser.add_argument('--follow', action='store_true', help='实时监控模式')
    parser.add_argument('--export-html', help='导出HTML报告的文件名')
    
    args = parser.parse_args()
    
    log_parser = LogParser(format_pattern=args.format, format_type=args.format_type)
    
    since = parse_time_arg(args.since)
    until = parse_time_arg(args.until)
    
    analyzer = LogAnalyzer(log_parser, since=since, until=until, slow_threshold=args.slow_threshold)
    
    if args.follow:
        follower = LogFollower(args.file, analyzer, log_parser)
        follower.follow()
        return
    
    print(f"正在分析文件: {args.file}")
    print("-" * 80)
    
    try:
        with open(args.file, 'r', encoding='utf-8', errors='ignore') as f:
            for i, line in enumerate(f, 1):
                analyzer.process_line(line)
                if i % 10000 == 0:
                    print(f"已处理 {i:,} 行...")
    except FileNotFoundError:
        print(f"错误: 文件 {args.file} 不存在")
        sys.exit(1)
    except Exception as e:
        print(f"读取文件错误: {e}")
        sys.exit(1)
    
    print(f"分析完成，共处理 {analyzer.total_requests:,} 条有效记录")
    print()
    
    print("=" * 80)
    print("📊 统计摘要")
    print("=" * 80)
    error_rate = (analyzer.error_requests / analyzer.total_requests * 100) if analyzer.total_requests > 0 else 0
    print(f"总请求数: {analyzer.total_requests:,}")
    print(f"错误请求数: {analyzer.error_requests:,}")
    print(f"错误率: {error_rate:.2f}%")
    print(f"慢请求数: {len(analyzer.slow_requests)}")
    print()
    
    print(f"TOP {args.top} IP地址:")
    for i, (ip, count) in enumerate(analyzer.get_top(analyzer.ip_counts, args.top), 1):
        print(f"  {i:2d}. {ip:<15} {count:>8,}")
    print()
    
    print(f"TOP {args.top} URL:")
    for i, (url, count) in enumerate(analyzer.get_top(analyzer.url_counts, args.top), 1):
        url_display = url[:50] + '...' if len(url) > 50 else url
        print(f"  {i:2d}. {url_display:<52} {count:>8,}")
    print()
    
    print(f"状态码统计:")
    for status, count in sorted(analyzer.status_counts.items()):
        print(f"  {status}: {count:,}")
    print()
    
    print("=" * 80)
    print("⚠️  异常检测")
    print("=" * 80)
    
    suspicious_ips = analyzer.detect_ip_frequency(args.freq_minutes, args.freq_threshold)
    if suspicious_ips:
        print(f"发现 {len(suspicious_ips)} 个可疑IP:")
        for item in suspicious_ips:
            print(f"  IP: {item['ip']} 在 {args.freq_minutes} 分钟内请求 {item['count']} 次")
    else:
        print("未发现可疑IP")
    
    error_spikes = analyzer.detect_error_spikes(threshold=args.spike_threshold)
    if error_spikes:
        print(f"\n发现 {len(error_spikes)} 个错误率突增点:")
        for spike in error_spikes[:5]:
            print(f"  {spike['time']}: 错误率 {spike['current_rate']:.2f}% (增幅 {spike['increase']:.1f}%)")
    else:
        print("\n未发现错误率突增")
    
    print()
    print("=" * 80)
    print("🌐 IP地址分类")
    print("=" * 80)
    classes = analyzer.classify_ips()
    for class_name in ['A', 'B', 'C']:
        ips = classes[class_name]
        if ips:
            print(f"Class {class_name} 类: {len(ips)} 个IP, 共 {sum(ips.values()):,} 次请求")
    
    if args.export_html:
        print()
        print(f"正在导出HTML报告到: {args.export_html}")
        reporter = HTMLReporter(analyzer)
        reporter.generate(args.export_html, suspicious_ips=suspicious_ips, error_spikes=error_spikes)
        print("报告导出完成!")


if __name__ == '__main__':
    main()
