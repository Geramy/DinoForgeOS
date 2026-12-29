#ifndef UV_DINOFORGE_H
#define UV_DINOFORGE_H

#define UV_PLATFORM_LOOP_FIELDS                                               \
  uv__io_t inotify_read_watcher;                                              \
  void* inotify_watchers;                                                     \
  int inotify_fd;                                                             \
  void* df_reaper;                                                            \

#define UV_PLATFORM_FS_EVENT_FIELDS                                           \
  struct uv__queue watchers;                                                  \
  void* df_fs_watch;                                                          \
  int wd;                                                                     \

#endif /* UV_DINOFORGE_H */
