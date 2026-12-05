import 'dart:async';

import 'package:flutter/foundation.dart';

/// Tracks the latest asynchronous request for one UI consumer:
/// - [ask] restarts a settle timer ([settle], 150 ms by default).
/// - While an un-cancellable load is in flight, the newest settled request is
///   parked and started when the current flight lands.
/// - Results and errors apply only if both generation and key are current.
/// - [lastGood] retains the most recent successful value across pending/error
///   transitions until [clear] resets it.
final class LatestRequest<V> extends ChangeNotifier {
  LatestRequest({
    this.settle = const Duration(milliseconds: 150),
    Timer Function(Duration, void Function()) startTimer = Timer.new,
  }) : assert(!settle.isNegative),
       _startTimer = startTimer;

  final Duration settle;
  final Timer Function(Duration, void Function()) _startTimer;

  Object? _key, _error;
  V? _value, _lastGood;
  var _hasKey = false, _hasValue = false, _hasLastGood = false;
  var _pending = false, _inFlight = false, _disposed = false;
  var _generation = 0;
  Timer? _timer;
  ({Object key, int generation, Future<V> Function() load})? _parked;

  Object? get key => _key;
  V? get value => _value;
  bool get hasValue => _hasValue;
  V? get lastGood => _lastGood;
  bool get hasLastGood => _hasLastGood;
  bool get pending => _pending;
  Object? get error => _error;

  /// Requests [load] for [key], restarting the settle timer and superseding
  /// any earlier request. A repeated call with the current [key] is a no-op
  /// unless [force] is true.
  void ask(
    Object key,
    Future<V> Function() load, {
    bool force = false,
    bool notify = true,
  }) {
    if (_disposed || (!force && _hasKey && _key == key)) return;
    _timer?.cancel();
    _timer = null;
    _parked = null;
    final generation = ++_generation;
    _key = key;
    _hasKey = true;
    _value = null;
    _hasValue = false;
    _error = null;
    _pending = true;
    if (notify && !_disposed) {
      notifyListeners();
      if (_disposed || _generation != generation) return;
    }
    if (settle <= Duration.zero) {
      _dispatch(key, generation, load);
    } else {
      _timer = _startTimer(settle, () {
        _timer = null;
        _dispatch(key, generation, load);
      });
    }
  }

  /// Adopts a synchronous cache hit [value] for [key], cancelling any pending
  /// settle timer and invalidating any older in-flight completion.
  void resolve(Object key, V value, {bool notify = true}) {
    if (_disposed) return;
    if (_hasKey && _key == key && !_pending && _hasValue && _value == value && _error == null) {
      return;
    }
    _timer?.cancel();
    _timer = null;
    _parked = null;
    _generation++;
    _key = key;
    _hasKey = true;
    _value = value;
    _hasValue = true;
    _lastGood = value;
    _hasLastGood = true;
    _error = null;
    _pending = false;
    if (notify && !_disposed) notifyListeners();
  }

  /// Cancels any pending timer, drops parked/in-flight completions, and resets
  /// state. Pass [keepLastGood] to retain [lastGood].
  void clear({bool keepLastGood = false, bool notify = true}) {
    if (_disposed) return;
    final changed =
        _hasKey || _pending || _hasValue || _error != null || (!keepLastGood && _hasLastGood);
    _timer?.cancel();
    _timer = null;
    _parked = null;
    _generation++;
    _key = null;
    _hasKey = false;
    _value = null;
    _hasValue = false;
    if (!keepLastGood) {
      _lastGood = null;
      _hasLastGood = false;
    }
    _error = null;
    _pending = false;
    if (changed && notify && !_disposed) notifyListeners();
  }

  void _dispatch(Object key, int generation, Future<V> Function() load) {
    if (_disposed || !_hasKey || _generation != generation || _key != key) return;
    if (_inFlight) {
      _parked = (key: key, generation: generation, load: load);
      return;
    }
    _run(key, generation, load);
  }

  void _run(Object key, int generation, Future<V> Function() load) {
    _inFlight = true;
    Future<V>.sync(load).then(
      (result) => _complete(key, generation, value: result, hasValue: true),
      onError: (Object error, StackTrace _) =>
          _complete(key, generation, error: error, hasValue: false),
    );
  }

  void _complete(
    Object key,
    int generation, {
    V? value,
    Object? error,
    required bool hasValue,
  }) {
    _inFlight = false;
    if (_disposed) {
      _parked = null;
      return;
    }
    final next = _parked;
    _parked = null;
    if (_hasKey && _generation == generation && _key == key) {
      _pending = false;
      if (hasValue) {
        _value = value;
        _hasValue = true;
        _lastGood = value;
        _hasLastGood = true;
        _error = null;
      } else {
        _value = null;
        _hasValue = false;
        _error = error;
      }
      notifyListeners();
    }
    if (!_disposed &&
        next != null &&
        _hasKey &&
        _generation == next.generation &&
        _key == next.key) {
      _run(next.key, next.generation, next.load);
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _timer?.cancel();
    _timer = null;
    _parked = null;
    _generation++;
    super.dispose();
  }
}
