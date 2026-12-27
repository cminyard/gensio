/*
 *  gensio - A library for abstracting stream I/O
 *  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
 *
 *  SPDX-License-Identifier: LGPL-2.1-only
 */

/* This code handles UDP network I/O. */

#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include <gensio/gensio.h>
#include <gensio/gensio_os_funcs.h>
#include <gensio/gensio_class.h>
#include <gensio/argvutils.h>
#include <gensio/gensio_osops.h>
#include <gensio/gensio_list.h>

#ifdef ENABLE_INTERNAL_TRACE
#define DEBUG_STATE
#endif

#if HAVE_UNIX
#include <sys/un.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pwd.h>
#include <grp.h>
#include <errno.h>
#include <unistd.h>

/*
 * This section is duplicated in gensio_net.c.  If you fix something
 * here, fix it there, too.
 */

#define SIZEOF_SOCKADDR_UN_HEADER \
    (sizeof(struct sockaddr_un) - \
     sizeof(((struct sockaddr_un *) 0)->sun_path))

#define MAX_UNIX_ADDR_PATH (sizeof(((struct sockaddr_un *) 0)->sun_path) + 1)
static void
get_unix_addr_path(struct gensio_addr *addr, char *path)
{
    struct sockaddr_storage taddr;
    struct sockaddr_un *sun = (struct sockaddr_un *) &taddr;
    gensiods len = sizeof(taddr);

    /* Remove the socket if it already exists. */
    gensio_addr_getaddr(addr, sun, &len);
    len -= SIZEOF_SOCKADDR_UN_HEADER;

    /*
     * Make sure the path is nil terminated.  See discussions
     * in the unix(7) man page on Linux for details.
     */
    memcpy(path, sun->sun_path, len);
    path[len] = '\0';
}
#endif

static void
netna_rm_unix_socket(struct gensio_addr *addr)
{
#if HAVE_UNIX
    char path[MAX_UNIX_ADDR_PATH];

    /* Remove the socket if it already exists. */
    get_unix_addr_path(addr, path);
    unlink(path);
#else
    (void) addr;
#endif
}
/*
 * Maximum UDP packet size, this avoids partial packet reads.  Probably
 * not a good idea to override this.
 */
#define GENSIO_DEFAULT_UDP_BUF_SIZE	65536

struct udpna_data;

enum udpn_state {
    UDPN_CLOSED = 0,
    UDPN_IN_OPEN,
    UDPN_OPEN,
    UDPN_IN_CLOSE
};

struct udpn_data {
    struct gensio *io;
    struct udpna_data *nadata;

    struct gensio_os_funcs *o;

    /* iod the original request came in on, for sending. */
    struct gensio_iod *myiod;

    bool read_enabled;	/* Read callbacks are enabled. */
    bool write_enabled;	/* Write callbacks are enabled. */
    bool in_read;	/* Currently in a read callback. */
    bool deferred_read;
    bool in_write;	/* Currently in a write callback. */
    bool write_pending; /* Need to redo the write callback. */
    bool in_open_cb;	/* Currently in an open callback. */
    bool in_close_cb;	/* Currently in a close callback. */
    bool extrainfo;	/* Deliver extrainfo to user? */

    enum udpn_state state;
    bool freed;		/* Freed during the close process. */

    gensio_done_err open_done;
    void *open_data;

    gensio_done close_done;
    void *close_data;

    bool deferred_op_pending;
    struct gensio_runner *deferred_op_runner;	/* NULL if not a client. */

    struct gensio_addr *raddr;		/* Points to remote, for convenience. */

    struct gensio_link link;
};

#define gensio_link_to_ndata(l) \
    gensio_container_of(l, struct udpn_data, link);

struct udpna_data;

#ifdef DEBUG_STATE
struct udp_state_trace {
    enum udpn_state old_state;
    enum udpn_state new_state;
    int line;
    bool readdisable;
};
#define STATE_TRACE_LEN 256
#else
#define i_udp_add_trace(nadata, ndata, new_state, line)
#endif

struct udpna_data {
    struct gensio_accepter *acc;
    struct gensio_list udpns;
    unsigned int udpn_count;
    unsigned int refcount;

    struct gensio_os_funcs *o;

    struct gensio_lock *lock;

    gensiods max_read_size;

    unsigned char *read_data;

    bool readhandler_read_disabled;
    gensiods data_pending_len;
    gensiods data_pos;
    struct udpn_data *pending_data_owner;

    struct gensio_list closed_udpns;

    int protocol;
    const char *typestr;

    struct gensio_addr *laddr;

#if HAVE_UNIX
    mode_t mode;
    bool mode_set;
    char *owner;
    char *group;
#endif
    /*
     * Used to run read callbacks from the selector to avoid running
     * it directly from user calls.
     */
    bool deferred_op_pending;
    struct gensio_runner *deferred_op_runner;

    bool in_new_connection;

    struct gensio_runner *enable_done_runner;
    gensio_acc_done enable_done;
    void *enable_done_data;

    bool is_dummy; /* Am I a dummy udpna? */

    bool enabled;
    bool closed;
    bool in_shutdown;
    bool disabled;
    bool freed;
    bool finished_free;
    gensio_acc_done shutdown_done;
    void *shutdown_data;

    struct gensio_addr *ai;		/* The address list for the portname. */
    struct gensio_opensocks *fds;	/* The file descriptor used for
					   the UDP ports. */
    unsigned int   nr_fds;
    unsigned int opensock_flags;

    unsigned int extrainfo; /* Is extrainfo enabled or disabled in the iod? */

    bool nocon;		/* Disable connection-oriented handling. */
    struct gensio_addr *curr_recvaddr;	/* Address of current received packet */

    bool in_write;
    unsigned int read_disable_count;
    bool read_disabled;
    unsigned int write_enable_count;

#ifdef DEBUG_STATE
    struct udp_state_trace state_trace[STATE_TRACE_LEN];
    unsigned int state_trace_pos;
#endif
};

static void udpna_do_free(struct udpna_data *nadata);

static void
i_udpna_lock(struct udpna_data *nadata)
{
    nadata->o->lock(nadata->lock);
}

static void
i_udpna_unlock(struct udpna_data *nadata)
{
    nadata->o->unlock(nadata->lock);
}

static void i_udpna_ref(struct udpna_data *nadata)
{
    assert(nadata->refcount > 0);
    nadata->refcount++;
}

static void i_udpna_deref(struct udpna_data *nadata)
{
    assert(nadata->refcount > 1);
    nadata->refcount--;
}

static void i_udpna_lock_and_ref(struct udpna_data *nadata)
{
    i_udpna_lock(nadata);
    i_udpna_ref(nadata);
}

static void i_udpna_deref_and_unlock(struct udpna_data *nadata)
{
    assert(nadata->refcount > 0);
    nadata->refcount--;
    if (nadata->refcount == 0) {
	i_udpna_unlock(nadata);
	udpna_do_free(nadata);
    } else {
	i_udpna_unlock(nadata);
    }
}

#ifdef DEBUG_STATE
static void
i_udp_add_trace(struct udpna_data *nadata, struct udpn_data *ndata,
		enum udpn_state new_state, int line)
{
    if (ndata)
	nadata->state_trace[nadata->state_trace_pos].old_state = ndata->state;
    else
	nadata->state_trace[nadata->state_trace_pos].old_state = 99;
    nadata->state_trace[nadata->state_trace_pos].new_state = new_state;
    nadata->state_trace[nadata->state_trace_pos].line = line;
    nadata->state_trace[nadata->state_trace_pos].readdisable =
	nadata->read_disabled;
    if (nadata->state_trace_pos == STATE_TRACE_LEN - 1)
	nadata->state_trace_pos = 0;
    else
	nadata->state_trace_pos++;
}

#define udpna_lock(nadata) do { \
	i_udpna_lock(nadata);				\
	i_udp_add_trace(nadata, NULL, 1001, __LINE__);	\
    } while(0)

#define udpna_unlock(nadata) do { \
	i_udp_add_trace(nadata, NULL, 1002, __LINE__);	\
	i_udpna_unlock(nadata);				\
    } while(0)

#define udpna_ref(nadata) do { \
	i_udpna_ref(nadata);				\
	i_udp_add_trace(nadata, NULL, 2000 + nadata->refcount, __LINE__); \
    } while(0)

#define udpna_deref(nadata) do { \
	i_udp_add_trace(nadata, NULL, 3000 + nadata->refcount, __LINE__); \
	i_udpna_deref(nadata);				\
    } while(0)

#define udpna_lock_and_ref(nadata) do { \
	i_udpna_lock_and_ref(nadata);			\
	i_udp_add_trace(nadata, NULL, 2000 + nadata->refcount, __LINE__); \
    } while(0)

#define udpna_deref_and_unlock(nadata) do { \
	i_udp_add_trace(nadata, NULL, 3000 + nadata->refcount, __LINE__); \
	i_udpna_deref_and_unlock(nadata);		\
    } while(0)

static void
i_udpn_set_state(struct udpn_data *ndata, enum udpn_state state, int line)
{
    i_udp_add_trace(ndata->nadata, ndata, state, line);
    ndata->state = state;
}

#define udpn_set_state(ndata, state) \
    i_udpn_set_state(ndata, state, __LINE__)

#else

#define udpna_lock i_udpna_lock
#define udpna_unlock i_udpna_unlock
#define udpna_ref i_udpna_ref
#define udpna_deref i_udpna_deref
#define udpna_lock_and_ref i_udpna_lock_and_ref
#define udpna_deref_and_unlock i_udpna_deref_and_unlock

static void
udpn_set_state(struct udpn_data *ndata, enum udpn_state state)
{
    ndata->state = state;
}


#endif

static void udpna_start_deferred_op(struct udpna_data *nadata)
{
    if (!nadata->deferred_op_pending) {
	udpna_ref(nadata);
	nadata->deferred_op_pending = true;
	nadata->o->run(nadata->deferred_op_runner);
    }
}

static void
udpn_remove_from_list(struct gensio_list *list, struct udpn_data *ndata)
{
    gensio_list_rm(list, &ndata->link);
}

static struct udpn_data *
udpn_find(struct gensio_list *list, struct gensio_addr *addr)
{
    struct gensio_link *l;

    gensio_list_for_each(list, l) {
	struct udpn_data *ndata = gensio_link_to_ndata(l);

	if (gensio_addr_equal(ndata->raddr, addr, true, false))
	    return ndata;
    }

    return NULL;
}

static void udpn_add_to_list(struct gensio_list *list, struct udpn_data *ndata)
{
    gensio_list_add_tail(list, &ndata->link);
}

static void
udpna_enable_read(struct udpna_data *nadata)
{
    unsigned int i;

    nadata->read_disabled = false;
    for (i = 0; i < nadata->nr_fds; i++)
	nadata->o->set_read_handler(nadata->fds[i].iod, true);
}

static void
udpna_disable_read(struct udpna_data *nadata)
{
    unsigned int i;

    nadata->read_disabled = true;
    for (i = 0; i < nadata->nr_fds; i++)
	nadata->o->set_read_handler(nadata->fds[i].iod, false);
}

static void udpna_check_read_state(struct udpna_data *nadata)
{
    if (nadata->read_disabled && nadata->read_disable_count == 0)
	udpna_enable_read(nadata);
    else if (!nadata->read_disabled && nadata->read_disable_count > 0)
	udpna_disable_read(nadata);
}

static void
i_udpna_fd_read_enable(struct udpna_data *nadata, int line)
{
    (void) line;

    assert(nadata->read_disable_count > 0);
    nadata->read_disable_count--;
    i_udp_add_trace(nadata, NULL, 5100 + nadata->read_disable_count, line);
    udpna_check_read_state(nadata);
}
#define udpna_fd_read_enable(nadata) i_udpna_fd_read_enable(nadata, __LINE__)

static void
i_udpna_fd_read_disable(struct udpna_data *nadata, int line)
{
    (void) line;

    nadata->read_disable_count++;
    i_udp_add_trace(nadata, NULL, 5200 + nadata->read_disable_count, line);
    udpna_check_read_state(nadata);
}
#define udpna_fd_read_disable(nadata) i_udpna_fd_read_disable(nadata, __LINE__)

/*
 * Drop the pending data.  If the read handler was called while that data
 * was pending, it added its own read disable, remove that, too.
 */
static void
udpna_clear_pending_data(struct udpna_data *nadata)
{
    nadata->pending_data_owner = NULL;
    nadata->data_pending_len = 0;
    if (nadata->readhandler_read_disabled) {
	nadata->readhandler_read_disabled = false;
	udpna_fd_read_enable(nadata);
    }
}

static void
udpna_disable_write(struct udpna_data *nadata)
{
    unsigned int i;

    for (i = 0; i < nadata->nr_fds; i++)
	nadata->o->set_write_handler(nadata->fds[i].iod, false);
}

static void
udpna_fd_write_disable(struct udpna_data *nadata)
{
    assert(nadata->write_enable_count > 0);
    nadata->write_enable_count--;
    if (nadata->write_enable_count == 0 && !nadata->in_write)
	udpna_disable_write(nadata);
}

static void
udpna_enable_write(struct udpna_data *nadata)
{
    unsigned int i;

    for (i = 0; i < nadata->nr_fds; i++)
	nadata->o->set_write_handler(nadata->fds[i].iod, true);
}

static void
udpna_fd_write_enable(struct udpna_data *nadata)
{
    if (nadata->write_enable_count == 0 && !nadata->in_write)
	udpna_enable_write(nadata);
    nadata->write_enable_count++;
}

static void
udpna_do_free(struct udpna_data *nadata)
{
    unsigned int i;

    for (i = 0; i < nadata->nr_fds; i++) {
	if (nadata->fds && nadata->fds[i].iod)
	    nadata->o->close(&nadata->fds[i].iod);
    }

    if (nadata->deferred_op_runner)
	nadata->o->free_runner(nadata->deferred_op_runner);
    if (nadata->enable_done_runner)
	nadata->o->free_runner(nadata->enable_done_runner);
    if (nadata->ai)
	gensio_addr_free(nadata->ai);
    if (nadata->laddr)
	gensio_addr_free(nadata->laddr);
#if HAVE_UNIX
    if (nadata->owner)
	nadata->o->free(nadata->o, nadata->owner);
    if (nadata->group)
	nadata->o->free(nadata->o, nadata->group);
#endif
    if (nadata->fds)
	nadata->o->free(nadata->o, nadata->fds);
    if (nadata->curr_recvaddr)
	gensio_addr_free(nadata->curr_recvaddr);
    if (nadata->read_data)
	nadata->o->free(nadata->o, nadata->read_data);
    if (nadata->lock)
	nadata->o->free_lock(nadata->lock);
    if (nadata->acc)
	gensio_acc_data_free(nadata->acc);
    nadata->o->free(nadata->o, nadata);
}

static void
udpna_fd_cleared(struct gensio_iod *iod, void *cbdata)
{
    struct udpna_data *nadata = cbdata;

    (void) iod;

    udpna_lock(nadata);
    udpna_deref_and_unlock(nadata);
}

static void
udpna_check_finish_free(struct udpna_data *nadata)
{
    unsigned int i;

    if (!nadata->closed || nadata->in_new_connection || nadata->udpn_count ||
		nadata->in_shutdown || !nadata->freed)
	return;
    if (nadata->finished_free)
	return;

    nadata->finished_free = true;
    udpna_deref(nadata);
    for (i = 0; i < nadata->nr_fds; i++) {
	udpna_ref(nadata);
	nadata->o->clear_fd_handlers(nadata->fds[i].iod);
    }

    if (nadata->protocol != GENSIO_NET_PROTOCOL_UDP) {
	/* Remove the sockets. */
	if (nadata->ai)
	    netna_rm_unix_socket(nadata->ai);
        if (nadata->laddr)
	    netna_rm_unix_socket(nadata->laddr);
    }
}

static void
udpn_do_free(struct udpn_data *ndata)
{
    if (ndata->io)
	gensio_data_free(ndata->io);
    if (ndata->deferred_op_runner)
	ndata->o->free_runner(ndata->deferred_op_runner);
    if (ndata->raddr)
	gensio_addr_free(ndata->raddr);
    ndata->o->free(ndata->o, ndata);
}

static void
udpn_finish_free(struct udpn_data *ndata)
{
    struct udpna_data *nadata = ndata->nadata;

    udpn_remove_from_list(&nadata->closed_udpns, ndata);
    assert(nadata->udpn_count > 0);
    nadata->udpn_count--;
    udpn_do_free(ndata);
    udpna_check_finish_free(nadata);
}

static int
udpn_write(struct gensio *io, gensiods *count,
	   const struct gensio_sg *sg, gensiods sglen,
	   const char *const *auxdata)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct gensio_addr *addr = NULL;
    unsigned int i;
    bool free_addr = false;
    int err;

    for (i = 0; auxdata && auxdata[i]; i++) {
	if (strncmp(auxdata[i], "addr:", 5) == 0) {
	    if (addr)
		gensio_addr_free(addr);
	    err = gensio_os_scan_netaddr(ndata->o, auxdata[i] + 5, false,
					 ndata->nadata->protocol, &addr);
	    if (err)
		return err;
	    free_addr = true;
	} else {
	    return GE_INVAL;
	}
    }

    if (!addr)
	addr = ndata->raddr;

    err = ndata->o->sendto(ndata->myiod, sg, sglen, count, 0, addr);
    if (free_addr)
	gensio_addr_free(addr);
    return err;
}

static void
udpn_finish_close(struct udpna_data *nadata, struct udpn_data *ndata)
{
    if (ndata->in_read || ndata->in_write || ndata->in_open_cb)
	return;

    udpn_set_state(ndata, UDPN_CLOSED);

    if (ndata->close_done) {
	void (*close_done)(struct gensio *io, void *close_data) =
	    ndata->close_done;
	void *close_data = ndata->close_data;

	ndata->close_done = NULL;
	ndata->in_close_cb = true;
	udpna_unlock(nadata);
	close_done(ndata->io, close_data);
	udpna_lock(nadata);
	ndata->in_close_cb = false;
    }

    if (nadata->pending_data_owner == ndata) {
	udpna_clear_pending_data(nadata);
    }

    if (ndata->freed && !ndata->deferred_op_pending)
	udpn_finish_free(ndata);
}

static void
udpn_finish_read(struct udpn_data *ndata)
{
    struct udpna_data *nadata = ndata->nadata;
    struct gensio *io = ndata->io;
    gensiods count;
    char raddrdata[200];
    char daddrdata[200];
    char ifidx[20];
    unsigned int auxi = 0;
    const char *auxmem[4] = { NULL, NULL, NULL, NULL };
    const char *const *auxdata = NULL;
    int err;
    gensiods pos;

 retry:
    udpna_unlock(nadata);
    count = nadata->data_pending_len;

    strcpy(raddrdata, "addr:");
    pos = 5;
    err = gensio_addr_to_str(nadata->curr_recvaddr, raddrdata, &pos,
			     sizeof(raddrdata));
    if (err) {
	strcpy(raddrdata, "err:addr:");
	strncpy(raddrdata + 9, gensio_err_to_str(err), sizeof(raddrdata) - 9);
	raddrdata[sizeof(raddrdata) - 1] = '\0';
	auxmem[auxi++] = raddrdata;
    } else if (strcmp(raddrdata, "addr:unix,") == 0) {
	/*
	 * We get this if the other end is a unix datagram socket that
	 * is not bound to an address.  Deliver it with no address.
	 */
    } else {
	/* It's a good address. */
	auxmem[auxi++] = raddrdata;
    }

    if (ndata->extrainfo) {
	/* Get the ifidx */
	if (gensio_addr_next(nadata->curr_recvaddr)) {
	    pos = 0;
	    err = gensio_addr_to_str(nadata->curr_recvaddr, ifidx, &pos,
				     sizeof(ifidx));
	    if (!err)
		auxmem[auxi++] = ifidx;
	}
	/* Get the destination address */
	if (gensio_addr_next(nadata->curr_recvaddr)) {
	    strncpy(daddrdata, "daddr:", sizeof(daddrdata));
	    pos = 6;
	    err = gensio_addr_to_str(nadata->curr_recvaddr, daddrdata, &pos,
				     sizeof(daddrdata));
	    if (!err) {
		/* Chop off the ,0 at the end. */
		pos -= 2;
		if (daddrdata[pos] == ',' && daddrdata[pos + 1] == '0')
		    daddrdata[pos] = '\0';
		auxmem[auxi++] = daddrdata;
	    }
	}
    }
    if (auxi > 0)
	auxdata = auxmem;

    err = gensio_cb(io, GENSIO_EVENT_READ, 0, nadata->read_data,
		    &count, auxdata);
    udpna_lock(nadata);
    if (err)
	goto out;

    if (ndata->state == UDPN_IN_CLOSE) {
	udpn_finish_close(nadata, ndata);
	goto out;
    }

    if (count < nadata->data_pending_len) {
	/* The user didn't comsume all the data */
	nadata->data_pending_len -= count;
	nadata->data_pos += count;
	if (ndata->state == UDPN_OPEN && ndata->read_enabled)
	    goto retry;
    } else {
	udpna_clear_pending_data(nadata);
    }
 out:
    ndata->in_read = false;
    udpna_check_read_state(nadata);
}

static void
udpna_deferred_op(struct gensio_runner *runner, void *cbdata)
{
    struct udpna_data *nadata = cbdata;

    (void) runner;

    udpna_lock(nadata);
    nadata->deferred_op_pending = false;
    if (nadata->pending_data_owner) {
	struct udpn_data *ndata = nadata->pending_data_owner;

	if (ndata->deferred_read) {
	    ndata->deferred_read = false;
	    if (ndata->read_enabled) {
		udpn_finish_read(ndata);
	    } else {
		/* We started to read, but didn't get to do it. */
		ndata->in_read = false;
	    }
	}
    }

    if (nadata->in_shutdown && !nadata->in_new_connection) {
	struct gensio_accepter *accepter = nadata->acc;

	nadata->in_shutdown = false;
	if (nadata->shutdown_done) {
	    udpna_unlock(nadata);
	    nadata->shutdown_done(accepter, nadata->shutdown_data);
	    udpna_lock(nadata);
	}
	udpna_check_finish_free(nadata);
    }

    if (!nadata->freed || !nadata->closed)
	udpna_check_read_state(nadata);
    udpna_deref_and_unlock(nadata);
}

static void
udpn_deferred_op(struct gensio_runner *runner, void *cbdata)
{
    struct udpn_data *ndata = cbdata;
    struct udpna_data *nadata = ndata->nadata;

    (void) runner;

    udpna_lock(nadata);
    ndata->deferred_op_pending = false;
    if (ndata->state == UDPN_IN_OPEN) {
	udpn_set_state(ndata, UDPN_OPEN);
	if (ndata->open_done) {
	    ndata->in_open_cb = true;
	    udpna_unlock(nadata);
	    ndata->open_done(ndata->io, 0, ndata->open_data);
	    udpna_lock(nadata);
	    ndata->in_open_cb = false;
	}
	udpna_check_read_state(nadata);
    }

    if (ndata->state == UDPN_IN_CLOSE)
	udpn_finish_close(nadata, ndata);
    else if (ndata->freed && !ndata->in_close_cb &&
	     !nadata->deferred_op_pending)
	udpn_finish_free(ndata);

    udpna_deref_and_unlock(nadata);
}

static void udpn_start_deferred_op(struct udpn_data *ndata)
{
    if (!ndata->deferred_op_pending) {
	udpna_ref(ndata->nadata);
	ndata->deferred_op_pending = true;
	ndata->o->run(ndata->deferred_op_runner);
    }
}

static int
udpn_open(struct gensio *io, gensio_done_err open_done, void *open_data)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct udpna_data *nadata = ndata->nadata;
    int err = GE_INUSE;

    udpna_lock(nadata);
    if (!gensio_is_client(ndata->io)) {
	err = GE_NOTSUP;
    } else if (ndata->state == UDPN_CLOSED) {
	udpn_remove_from_list(&nadata->closed_udpns, ndata);
	udpn_add_to_list(&nadata->udpns, ndata);
	udpna_fd_read_disable(nadata);
	udpn_set_state(ndata, UDPN_IN_OPEN);
	ndata->open_done = open_done;
	ndata->open_data = open_data;
	udpn_start_deferred_op(ndata);
	err = 0;
    }
    udpna_unlock(nadata);

    return err;
}

static void
udpn_start_close(struct udpn_data *ndata,
		 gensio_done close_done, void *close_data)
{
    struct udpna_data *nadata = ndata->nadata;

    if (nadata->pending_data_owner == ndata) {
	if (ndata->deferred_read) {
	    /*
	     * If there is a read pending on a deferred op, it won't
	     * get called now that this is closed.  So cancel it so
	     * the close will finish
	     */
	    ndata->deferred_read = false;
	    ndata->in_read = false;
	}
	udpna_clear_pending_data(nadata);
    }
    ndata->close_done = close_done;
    ndata->close_data = close_data;

    if (ndata->read_enabled)
	ndata->read_enabled = false;
    else
	udpna_fd_read_enable(nadata);

    if (ndata->write_enabled) {
	ndata->write_enabled = false;
	udpna_fd_write_disable(nadata);
    }

    udpn_remove_from_list(&nadata->udpns, ndata);
    udpn_add_to_list(&nadata->closed_udpns, ndata);
    udpn_set_state(ndata, UDPN_IN_CLOSE);

    udpn_start_deferred_op(ndata);
}

static bool
udpn_is_closed(struct udpn_data *ndata)
{
    return (ndata->state == UDPN_CLOSED || ndata->state == UDPN_IN_CLOSE);
}

static int
udpn_close(struct gensio *io, gensio_done close_done, void *close_data)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct udpna_data *nadata = ndata->nadata;
    int err = GE_INUSE;

    udpna_lock(nadata);
    if (!udpn_is_closed(ndata)) {
	udpn_start_close(ndata, close_done, close_data);
	err = 0;
    }
    udpna_unlock(nadata);

    return err;
}

static void
udpn_free(struct gensio *io)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct udpna_data *nadata = ndata->nadata;

    udpna_lock_and_ref(nadata);
    ndata->freed = true;
    if (ndata->state == UDPN_IN_CLOSE)
	ndata->close_done = NULL;
    else if (ndata->state != UDPN_CLOSED)
	udpn_start_close(ndata, NULL, NULL);
    else if (!ndata->in_close_cb && !ndata->deferred_op_pending)
	udpn_finish_free(ndata);
    udpna_deref_and_unlock(nadata);
}

static void
udpn_set_read_callback_enable(struct gensio *io, bool enabled)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct udpna_data *nadata = ndata->nadata;
    bool my_data_pending;

    udpna_lock(nadata);
    if (udpn_is_closed(ndata) || ndata->read_enabled == enabled)
	goto out_unlock;

    if (enabled) {
	assert(nadata->read_disable_count > 0);
	nadata->read_disable_count--;
	i_udp_add_trace(nadata, NULL, 5300 + nadata->read_disable_count,
			__LINE__);
    } else {
	nadata->read_disable_count++;
	i_udp_add_trace(nadata, NULL, 5400 + nadata->read_disable_count,
			__LINE__);
    }
    ndata->read_enabled = enabled;
    my_data_pending = (nadata->data_pending_len &&
		       nadata->pending_data_owner == ndata);
    if (ndata->in_read || ndata->state == UDPN_IN_OPEN ||
		(my_data_pending && !enabled)) {
	/* Nothing to do. */
    } else if (enabled && my_data_pending) {
	ndata->in_read = true;
	ndata->deferred_read = true;
	/* Call the read from the selector to avoid lock nesting issues. */
	udpna_start_deferred_op(nadata);
    } else {
	udpna_check_read_state(nadata);
    }
 out_unlock:
    udpna_unlock(nadata);
}

static void
udpn_set_write_callback_enable(struct gensio *io, bool enabled)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct udpna_data *nadata = ndata->nadata;

    udpna_lock(nadata);
    if (udpn_is_closed(ndata))
	goto out_unlock;
    if (ndata->write_enabled != enabled) {
	ndata->write_enabled = enabled;
	if (ndata->state == UDPN_IN_OPEN)
	    goto out_unlock;
	if (enabled)
	    udpna_fd_write_enable(ndata->nadata);
	else
	    udpna_fd_write_disable(ndata->nadata);
    }
 out_unlock:
    udpna_unlock(nadata);
}

static void
udpn_disable(struct gensio *io)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct udpna_data *nadata = ndata->nadata;

    if (ndata->read_enabled) {
	udpna_fd_read_disable(nadata);
	ndata->read_enabled = false;
    }

    if (ndata->write_enabled) {
	udpna_fd_write_disable(nadata);
	ndata->write_enabled = false;
    }

    ndata->close_done = NULL;
    udpn_remove_from_list(&nadata->udpns, ndata);
    udpn_add_to_list(&nadata->closed_udpns, ndata);
    udpn_set_state(ndata, UDPN_CLOSED);
    nadata->disabled = true;
}

static void
udpn_handle_write_incoming(struct udpna_data *nadata, struct udpn_data *ndata)
{
    struct gensio *io = ndata->io;
    int err;

    if (ndata->in_write) {
	/* Only one write callback at a time. */
	ndata->write_pending = true;
	return;
    }
    ndata->in_write = true;
 retry:
    udpna_unlock(nadata);
    err = gensio_cb(io, GENSIO_EVENT_WRITE_READY, 0, NULL, NULL, NULL);
    udpna_lock(nadata);
    if (err)
	goto out;
    if (ndata->write_pending) {
	/* Another write came in while we were unlocked.  Retry. */
	ndata->write_pending = false;
	if (ndata->write_enabled)
	    goto retry;
    }
 out:
    ndata->in_write = false;

    if (ndata->state == UDPN_IN_CLOSE)
	udpn_finish_close(nadata, ndata);
}

static void
udpna_writehandler(struct gensio_iod *iod, void *cbdata)
{
    struct udpna_data *nadata = cbdata;
    struct gensio_link *l;

    (void) iod;

    udpna_lock_and_ref(nadata);
    if (nadata->in_write) {
	udpna_disable_write(nadata);
	goto out_unlock;
    }

    gensio_list_for_each(&nadata->udpns, l) {
	struct udpn_data *ndata = gensio_link_to_ndata(l);

	if (ndata->write_enabled) {
	    udpn_handle_write_incoming(nadata, ndata);
	    /*
	     * Only handle one per callback, the above call releases
	     * the lock and can result in the list changing.
	     */
	    break;
	}
    }
    if (nadata->write_enable_count > 0)
	udpna_enable_write(nadata);
 out_unlock:
    udpna_deref_and_unlock(nadata);
}

static int
udpna_control_laddr(struct udpna_data *nadata, bool get,
		    char *data, gensiods *datalen)
{
    unsigned int i;
    struct gensio_addr *addr;
    gensiods pos = 0;
    int rv;

    if (!get)
	return GE_NOTSUP;

    if (!nadata->fds)
	return GE_NOTREADY;

    i = strtoul(data, NULL, 0);
    if (i >= nadata->nr_fds)
	return GE_NOTFOUND;

    rv = nadata->o->sock_control(nadata->fds[i].iod,
				 GENSIO_SOCKCTL_GET_SOCKNAME,
				 &addr, NULL);
    if (rv)
	return rv;

    rv = gensio_addr_to_str(addr, data, &pos, *datalen);
    gensio_addr_free(addr);
    if (rv)
	return rv;

    *datalen = pos;
    return 0;
}

static int
udpna_control_raddr(struct udpn_data *ndata, bool get,
		    char *data, gensiods *datalen)
{
    unsigned int i;
    gensiods pos = 0;
    int rv;

    if (!get)
	return GE_NOTSUP;

    i = strtoul(data, NULL, 0);
    if (i > 0)
	return GE_NOTFOUND;

    rv = gensio_addr_to_str(ndata->raddr, data, &pos, *datalen);
    if (rv)
	return rv;

    *datalen = pos;
    return 0;
}

static int
udpna_control_lport(struct udpna_data *nadata, bool get,
		    char *data, gensiods *datalen)
{
    int rv;
    unsigned int i;
    gensiods size;

    if (!get)
	return GE_NOTSUP;

    if (!nadata->fds)
	return GE_NOTREADY;

    i = strtoul(data, NULL, 0);
    if (i >= nadata->nr_fds)
	return GE_NOTFOUND;

    size = sizeof(unsigned int);
    rv = nadata->o->sock_control(nadata->fds[i].iod, GENSIO_SOCKCTL_GET_PORT,
				 &i, &size);
    if (rv)
	return rv;
    *datalen = snprintf(data, *datalen, "%d", i);
    return 0;
}

static int
udpn_control(struct gensio *io, bool get, int option,
	     char *data, gensiods *datalen)
{
    struct udpn_data *ndata = gensio_get_gensio_data(io);
    struct udpna_data *nadata = ndata->nadata;
    struct gensio_os_funcs *o = nadata->o;
    gensiods size;
    int err;

    switch(option) {
    case GENSIO_CONTROL_MAX_WRITE_PACKET:
	if (!get)
	    return GE_NOTSUP;
	/*
	 * This is the maximum size for a normal IPv4 UDP packet (per
	 * wikipedia).  IPv6 jumbo packets can go larger, but this should
	 * be safe to advertise.
	 */
	*datalen = snprintf(data, *datalen, "%d", 65507);
	break;

    case GENSIO_CONTROL_LADDR:
	return udpna_control_laddr(nadata, get, data, datalen);

    case GENSIO_CONTROL_RADDR:
	return udpna_control_raddr(ndata, get, data, datalen);

    case GENSIO_CONTROL_RADDR_BIN:
	if (!get)
	    return GE_NOTSUP;
	gensio_addr_getaddr(ndata->raddr, data, datalen);
	break;

    case GENSIO_CONTROL_LPORT:
	if (nadata->protocol != GENSIO_NET_PROTOCOL_UDP)
	    return GE_NOTSUP;
	return udpna_control_lport(nadata, get, data, datalen);

    case GENSIO_CONTROL_ADD_MCAST:
    case GENSIO_CONTROL_DEL_MCAST: {
	struct gensio_addr *addr;

	if (nadata->protocol != GENSIO_NET_PROTOCOL_UDP)
	    return GE_NOTSUP;
	err = gensio_scan_network_addr(nadata->o, data,
				       GENSIO_NET_PROTOCOL_UDP, &addr);
	if (err)
	    return err;
	if (option == GENSIO_CONTROL_ADD_MCAST)
	    err = nadata->o->mcast_add(nadata->fds->iod, addr, 0, false);
	else
	    err = nadata->o->mcast_del(nadata->fds->iod, addr, 0, false);
	gensio_addr_free(addr);
	return err;
    }

    case GENSIO_CONTROL_MCAST_LOOP: {
	bool mcast_loop;
	gensiods size = sizeof(mcast_loop);
	struct gensio_iod *iod = nadata->fds->iod;

	if (nadata->protocol != GENSIO_NET_PROTOCOL_UDP)
	    return GE_NOTSUP;
	if (get) {
	    err = o->sock_control(iod, GENSIO_SOCKCTL_GET_MCAST_LOOP,
				  &mcast_loop, &size);
	    if (err)
		return err;
	    if (mcast_loop)
		*datalen = snprintf(data, *datalen, "true");
	    else
		*datalen = snprintf(data, *datalen, "false");
	} else {
	    if (strncasecmp(data, "true", *datalen))
		mcast_loop = true;
	    else if (strncasecmp(data, "false", *datalen))
		mcast_loop = false;
	    else
		return GE_INVAL;
	    return o->sock_control(iod, GENSIO_SOCKCTL_SET_MCAST_LOOP,
				   &mcast_loop, &size);
	}
	break;
    }

    case GENSIO_CONTROL_MCAST_TTL: {
	unsigned int ttl;
	gensiods size = sizeof(ttl);
	struct gensio_iod *iod = nadata->fds->iod;

	if (nadata->protocol != GENSIO_NET_PROTOCOL_UDP)
	    return GE_NOTSUP;
	if (get) {
	    err = o->sock_control(iod, GENSIO_SOCKCTL_SET_MCAST_TTL,
				  &ttl, &size);
	    if (err)
		return err;
	    *datalen = snprintf(data, *datalen, "%u", ttl);
	} else {
	    ttl = strtoul(data, NULL, 0);
	    return o->sock_control(iod, GENSIO_SOCKCTL_SET_MCAST_TTL,
				   &ttl, &size);
	}
	break;
    }

    case GENSIO_CONTROL_EXTRAINFO: {
	int val;
	gensiods size = sizeof(val);
	struct gensio_iod *iod = nadata->fds->iod;

	if (get) {
	    err = o->sock_control(iod, GENSIO_SOCKCTL_GET_EXTRAINFO,
				  &val, &size);
	    if (err)
		return err;
	    *datalen = snprintf(data, *datalen, "%u", val);
	} else {
	    val = !!strtoul(data, NULL, 0);
	    udpna_lock(nadata);
	    if (ndata->extrainfo != val) {
		if ((val && nadata->extrainfo == 0) ||
			(!val && nadata->extrainfo == 1)) {
		    err = o->sock_control(iod, GENSIO_SOCKCTL_SET_EXTRAINFO,
					  &val, &size);
		    if (err)
			return err;
		    ndata->extrainfo = val;
		    if (val)
			nadata->extrainfo++;
		    else
			nadata->extrainfo--;
		}
	    }
	    udpna_unlock(nadata);
	}
	break;
    }

    case GENSIO_CONTROL_DRAIN_COUNT: {
	struct gensio_iod *iod = nadata->fds->iod;

	if (!get)
	    return GE_NOTSUP;
	err = o->bufcount(iod, GENSIO_OUT_BUF, &size);
	if (err)
	    return err;
	*datalen = snprintf(data, *datalen, "%lu", (unsigned long) size);
	return 0;

    default:
	return GE_NOTSUP;
    }
    }
    return 0;
}

static int
gensio_udp_func(struct gensio *io, int func, gensiods *count,
		const void *cbuf, gensiods buflen, void *buf,
		const char *const *auxdata)
{
    switch (func) {
    case GENSIO_FUNC_WRITE_SG:
	return udpn_write(io, count, cbuf, buflen, auxdata);

    case GENSIO_FUNC_OPEN:
	return udpn_open(io, (void *) cbuf, buf);

    case GENSIO_FUNC_CLOSE:
	return udpn_close(io, (void *) cbuf, buf);

    case GENSIO_FUNC_FREE:
	udpn_free(io);
	return 0;

    case GENSIO_FUNC_SET_READ_CALLBACK:
	udpn_set_read_callback_enable(io, buflen);
	return 0;

    case GENSIO_FUNC_SET_WRITE_CALLBACK:
	udpn_set_write_callback_enable(io, buflen);
	return 0;

    case GENSIO_FUNC_DISABLE:
	udpn_disable(io);
	return 0;

    case GENSIO_FUNC_CONTROL:
	return udpn_control(io, *((bool *) cbuf), buflen, buf, count);

    default:
	return GE_NOTSUP;
    }
}

static struct udpn_data *
udp_alloc_gensio(struct udpna_data *nadata, struct gensio_iod *iod,
		 const struct gensio_addr *addr,
		 gensio_event cb, void *user_data,
		 struct gensio_list *starting_list)
{
    struct udpn_data *ndata = nadata->o->zalloc(nadata->o, sizeof(*ndata));

    if (!ndata)
	return NULL;

    ndata->o = nadata->o;
    ndata->nadata = nadata;

    ndata->deferred_op_runner = ndata->o->alloc_runner(ndata->o,
						       udpn_deferred_op, ndata);
    if (!ndata->deferred_op_runner) {
	nadata->o->free(nadata->o, ndata);
	return NULL;
    }

    ndata->raddr = gensio_addr_dup(addr);
    if (!ndata->raddr) {
	ndata->o->free_runner(ndata->deferred_op_runner);
	nadata->o->free(nadata->o, ndata);
	return NULL;
    }

    ndata->io = gensio_data_alloc(nadata->o, cb, user_data, gensio_udp_func,
				  NULL, nadata->typestr, ndata);
    if (!ndata->io) {
	gensio_addr_free(ndata->raddr);
	ndata->o->free_runner(ndata->deferred_op_runner);
	nadata->o->free(nadata->o, ndata);
	return NULL;
    }
    gensio_set_is_packet(ndata->io, true);

    ndata->myiod = iod;

    /* Stick it on the end of the list. */
    udpn_add_to_list(starting_list, ndata);
    nadata->udpn_count++;

    return ndata;
}

static void
udpna_readhandler(struct gensio_iod *iod, void *cbdata)
{
    struct udpna_data *nadata = cbdata;
    struct udpn_data *ndata;
    gensiods datalen;
    int err;

    udpna_lock_and_ref(nadata);
    if (nadata->data_pending_len) {
	/*
	 * We are already handling a packet, but we are lazy and don't
	 * turn off the read handler unless we get a new packet.  It
	 * will be re-enabled when the packet handling is finished.
	 */
	if (!nadata->readhandler_read_disabled) {
	    nadata->readhandler_read_disabled = true;
	    udpna_fd_read_disable(nadata);
	}
	goto out_unlock;
    }

    err = nadata->o->recvfrom(iod, nadata->read_data, nadata->max_read_size,
			      &datalen, 0, nadata->curr_recvaddr);
    if (err) {
	if (!nadata->is_dummy)
	    /* Don't log on dummy accepters. */
	    gensio_acc_log(nadata->acc, GENSIO_LOG_ERR,
			   "Could not accept on UDP: %s",
			   gensio_err_to_str(err));
	goto out_unlock;
    }
    if (datalen == 0)
	goto out_unlock;

    nadata->data_pending_len = datalen;
    nadata->data_pos = 0;

    if (nadata->nocon) {
	if (gensio_list_empty(&nadata->udpns)) {
	    ndata = NULL;
	} else {
	    ndata = gensio_link_to_ndata(gensio_list_first(&nadata->udpns));
	}
    } else {
	ndata = udpn_find(&nadata->udpns, nadata->curr_recvaddr);
    }
    if (ndata) {
	/* Data belongs to an existing connection. */
	nadata->pending_data_owner = ndata;
	goto got_ndata;
    }

    if (nadata->closed || !nadata->enabled) {
	nadata->data_pending_len = 0;
	goto out_unlock_enable;
    }

    /* New connection. */
    ndata = udp_alloc_gensio(nadata, iod, nadata->curr_recvaddr,
			     NULL, NULL, &nadata->udpns);
    if (!ndata)
	goto out_nomem;

    udpn_set_state(ndata, UDPN_OPEN);
    nadata->read_disable_count++;
    i_udp_add_trace(nadata, NULL, 5500 + nadata->read_disable_count, __LINE__);

    nadata->pending_data_owner = ndata;
    nadata->in_new_connection = true;
    ndata->in_read = true;
    udpna_unlock(nadata);

    gensio_acc_cb(nadata->acc, GENSIO_ACC_EVENT_NEW_CONNECTION, ndata->io);

    udpna_lock(nadata);
    ndata->in_read = false;
    while (nadata->enable_done) {
	gensio_acc_done enable_done = nadata->enable_done;
	void *enable_done_data = nadata->enable_done_data;

	nadata->enable_done = NULL;
	udpna_unlock(nadata);
	enable_done(nadata->acc, enable_done_data);
	udpna_lock(nadata);
    }
    nadata->in_new_connection = false;

    if (ndata->state == UDPN_OPEN) {
    got_ndata:
	if (ndata->read_enabled && !ndata->in_read) {
	    ndata->in_read = true;
	    udpn_finish_read(ndata);
	}
    } else {
	nadata->data_pending_len = 0;
    }

    if (ndata->state == UDPN_IN_CLOSE) {
	udpn_finish_close(nadata, ndata);
	goto out_unlock_enable;
    }

    if (nadata->in_shutdown) {
	struct gensio_accepter *accepter = nadata->acc;

	nadata->in_shutdown = false;
	ndata->in_read = true;
	udpna_unlock(nadata);
	if (nadata->shutdown_done)
	    nadata->shutdown_done(accepter, nadata->shutdown_data);
	udpna_lock(nadata);
	ndata->in_read = false;
    }
    udpna_check_finish_free(nadata);
    goto out_unlock_enable;

 out_nomem:
    nadata->data_pending_len = 0;
    gensio_acc_log(nadata->acc, GENSIO_LOG_ERR,
		   "Out of memory allocating for udp port");
 out_unlock_enable:
    if (nadata->readhandler_read_disabled) {
	nadata->readhandler_read_disabled = false;
	udpna_fd_read_enable(nadata);
    }
 out_unlock:
    udpna_deref_and_unlock(nadata);
}

#if HAVE_UNIX
/* Duplicated in gensio_net.c, along with the next function */
static int
netna_setup_unix_perms(struct gensio_os_funcs *o, struct gensio_addr *addr,
		       bool mode_set, int mode,
		       const char *owner, const char *group)
{
    /* uid_t can be unsigned, do a cast to avoid warnings. */
#define GENSIO_UID_INVALID_VAL ((uid_t) -1)
    char pwbuf[16384];
    uid_t ownerid = GENSIO_UID_INVALID_VAL;
    uid_t groupid = GENSIO_UID_INVALID_VAL;
    int err;
    char unpath[MAX_UNIX_ADDR_PATH];

    get_unix_addr_path(addr, unpath);

    /* Set up perms for Unix domain sockets. */
    if (mode_set) {
	err = chmod(unpath, mode);
	if (err)
	    goto out_errno;
    }

    if (owner) {
	struct passwd pwdbuf, *pwd;

	err = getpwnam_r(owner, &pwdbuf, pwbuf, sizeof(pwbuf), &pwd);
	if (err)
	    goto out_errno;
	if (!pwd) {
	    err = ENOENT;
	    goto out_err;
	}
	ownerid = pwd->pw_uid;
    }

    if (group) {
	struct group grpbuf, *grp;

	err = getgrnam_r(group, &grpbuf, pwbuf, sizeof(pwbuf), &grp);
	if (err)
	    goto out_errno;
	if (!grp) {
	    err = ENOENT;
	    goto out_err;
	}
	groupid = grp->gr_gid;
    }

    if (ownerid != GENSIO_UID_INVALID_VAL
		|| groupid != GENSIO_UID_INVALID_VAL) {
	err = chown(unpath, ownerid, groupid);
	if (err)
	    goto out_errno;
    }
    return 0;

 out_errno:
    err = errno;
 out_err:
    return gensio_os_err_to_err(o, err);
}
#endif

static int
netna_b4_listen(struct gensio_iod *iod, void *data)
{
    struct udpna_data *nadata = data;

    (void) iod;

    if (nadata->protocol == GENSIO_NET_PROTOCOL_UDP)
	return 0;

#if HAVE_UNIX
    return netna_setup_unix_perms(nadata->o, nadata->ai, nadata->mode_set,
				  nadata->mode, nadata->owner, nadata->group);
#else
    return GE_NOTSUP;
#endif
}

static int
udpna_startup(struct gensio_accepter *accepter)
{
    struct udpna_data *nadata = gensio_acc_get_gensio_data(accepter);
    int rv = 0;

    udpna_lock(nadata);
    if (!nadata->fds) {
	rv = gensio_os_open_listen_sockets(nadata->o, nadata->ai,
				   udpna_readhandler, udpna_writehandler,
				   udpna_fd_cleared, netna_b4_listen, nadata,
				   nadata->opensock_flags,
				   &nadata->fds, &nadata->nr_fds);
	if (rv)
	    goto out_unlock;
    }

    nadata->enabled = true;
    udpna_enable_read(nadata);
 out_unlock:
    udpna_unlock(nadata);

    return rv;
}

static int
udpna_shutdown(struct gensio_accepter *accepter,
	       gensio_acc_done shutdown_done, void *shutdown_data)
{
    struct udpna_data *nadata = gensio_acc_get_gensio_data(accepter);
    int rv = 0;

    udpna_lock(nadata);
    if (!nadata->in_shutdown && !nadata->closed) {
	nadata->enabled = false;
	nadata->in_shutdown = true;
	nadata->closed = true;
	nadata->shutdown_done = shutdown_done;
	nadata->shutdown_data = shutdown_data;
	if (!nadata->in_new_connection)
	    udpna_start_deferred_op(nadata);
    } else {
	rv = GE_NOTREADY;
    }
    udpna_unlock(nadata);

    return rv;
}

static void
udpna_enable_op(struct gensio_runner *runner, void *cb_data)
{
    struct udpna_data *nadata = cb_data;

    (void) runner;

    udpna_lock(nadata);
    if (nadata->enable_done) {
	gensio_acc_done done = nadata->enable_done;
	void *done_data = nadata->enable_done_data;

	nadata->enable_done = NULL;
	udpna_unlock(nadata);
	done(nadata->acc, done_data);
	udpna_lock(nadata);
    }
    udpna_deref_and_unlock(nadata);
}

static int
udpna_set_accept_callback_enable(struct gensio_accepter *accepter, bool enabled,
				 gensio_acc_done done, void *done_data)
{
    struct udpna_data *nadata = gensio_acc_get_gensio_data(accepter);
    int rv = 0;

    udpna_lock(nadata);
    if (nadata->enable_done) {
	rv = GE_INUSE;
    } else {
	nadata->enabled = enabled;
	nadata->enable_done = done;
	nadata->enable_done_data = done_data;
	if (!nadata->in_new_connection) {
	    udpna_ref(nadata);
	    nadata->o->run(nadata->enable_done_runner);
	}
    }
    udpna_unlock(nadata);

    return rv;
}

static void
udpna_free(struct gensio_accepter *accepter)
{
    struct udpna_data *nadata = gensio_acc_get_gensio_data(accepter);

    udpna_lock_and_ref(nadata);

    assert(!nadata->freed);
    nadata->enabled = false;
    nadata->closed = true;
    nadata->freed = true;

    if (!nadata->disabled) {
	udpna_check_finish_free(nadata);
    } else {
	if (nadata->udpn_count == 0) {
	    unsigned int i;

	    for (i = 0; i < nadata->nr_fds; i++) {
		if (nadata->fds[i].iod)
		    nadata->o->clear_fd_handlers_norpt(nadata->fds[i].iod);
	    }
	    for (i = 0; i < nadata->nr_fds; i++) {
		if (nadata->fds[i].iod)
		    nadata->o->close(&nadata->fds[i].iod);
	    }
	}
    }
    udpna_deref_and_unlock(nadata);
}

static void
udpna_disable(struct gensio_accepter *accepter)
{
    struct udpna_data *nadata = gensio_acc_get_gensio_data(accepter);

    nadata->enabled = false;
    nadata->in_shutdown = false;
    nadata->shutdown_done = NULL;
    nadata->disabled = true;
}

static int
udpna_str_to_gensio(struct gensio_accepter *accepter, const char *addrstr,
		    gensio_event cb, void *user_data, struct gensio **new_net)
{
    struct udpna_data *nadata = gensio_acc_get_gensio_data(accepter);
    struct udpn_data *ndata = NULL;
    struct gensio_addr *addr = NULL;
    unsigned int fdi;
    int err;
    const char **iargs;
    bool is_port_set;
    int protocol = 0;

    err = gensio_scan_network_port(nadata->o, addrstr, false, &addr,
				   &protocol, &is_port_set, NULL, &iargs);
    if (err)
	return err;

    err = GE_INVAL;
    if (protocol != nadata->protocol)
	goto out_err;
    if (protocol == GENSIO_NET_PROTOCOL_UDP && !is_port_set)

    /* Don't accept any args, we can't set the readbuf size here. */
    if (iargs && iargs[0])
	goto out_err;

    /* Use the first address with the same family. */
    for (fdi = 0; fdi < nadata->nr_fds; fdi++) {
	if (gensio_addr_family_supports(addr, nadata->fds[fdi].family,
					nadata->fds[fdi].flags))
	    goto found;
    }

    goto out_err;

 found:

    udpna_lock(nadata);
    ndata = udpn_find(&nadata->udpns, addr);
    if (!ndata)
	ndata = udpn_find(&nadata->closed_udpns, addr);
    if (ndata) {
	udpna_unlock(nadata);
	err = GE_EXISTS;
	goto out_err;
    }

    ndata = udp_alloc_gensio(nadata, nadata->fds[fdi].iod, addr,
			     cb, user_data, &nadata->closed_udpns);
    if (!ndata) {
	udpna_unlock(nadata);
	err = GE_NOMEM;
	goto out_err;
    }

    gensio_set_is_client(ndata->io, true);

    udpn_start_deferred_op(ndata);
    udpna_unlock(nadata);

    *new_net = ndata->io;

    err = 0;

 out_err:
    if (addr)
	gensio_addr_free(addr);
    if (iargs)
	gensio_argv_free(nadata->o, iargs);

    return err;
}

static int
udpna_control(struct gensio_accepter *acc, bool get,
	      unsigned int option, char *data, gensiods *datalen)
{
    struct udpna_data *nadata = gensio_acc_get_gensio_data(acc);

    switch (option) {
    case GENSIO_ACC_CONTROL_LADDR:
	return udpna_control_laddr(nadata, get, data, datalen);

    case GENSIO_ACC_CONTROL_LPORT:
	return udpna_control_lport(nadata, get, data, datalen);

    default:
	return GE_NOTSUP;
    }
}

static int
gensio_acc_udp_func(struct gensio_accepter *acc, int func, int val,
		    const char *addr, void *done, void *data,
		    const void *data2, void *ret)
{
    (void) data2;

    switch (func) {
    case GENSIO_ACC_FUNC_STARTUP:
	return udpna_startup(acc);

    case GENSIO_ACC_FUNC_SHUTDOWN:
	return udpna_shutdown(acc, done, data);

    case GENSIO_ACC_FUNC_SET_ACCEPT_CALLBACK:
	return udpna_set_accept_callback_enable(acc, val, done, data);

    case GENSIO_ACC_FUNC_FREE:
	udpna_free(acc);
	return 0;

    case GENSIO_ACC_FUNC_STR_TO_GENSIO:
	return udpna_str_to_gensio(acc, addr, done, data, ret);

    case GENSIO_ACC_FUNC_DISABLE:
	udpna_disable(acc);
	return 0;

    case GENSIO_ACC_FUNC_CONTROL:
	return udpna_control(acc, (bool) val, *((unsigned int *) done),
			     (char *) data, (gensiods *) ret);

    default:
	return GE_NOTSUP;
    }
}

struct dgram_accepter_data {
    int protocol;
    const char *typestr;
    bool reuseaddr;
    gensiods max_read_size;
#if HAVE_UNIX
    unsigned int mode;
    bool mode_set;
    const char *owner;
    const char *group;
#endif
};

static int
i_dgram_gensio_accepter_alloc(const struct gensio_addr *iai,
			      struct gensio_os_funcs *o,
			      gensio_accepter_event cb, void *user_data,
			      struct dgram_accepter_data *d,
			      struct gensio_accepter **accepter)
{
    struct udpna_data *nadata;

    nadata = o->zalloc(o, sizeof(*nadata));
    if (!nadata)
	return GE_NOMEM;
    nadata->o = o;
    gensio_list_init(&nadata->udpns);
    gensio_list_init(&nadata->closed_udpns);
    nadata->refcount = 1;
    nadata->protocol = d->protocol;
    nadata->typestr = d->typestr;
#if HAVE_UNIX
    nadata->mode = d->mode;
    nadata->mode_set = d->mode_set;
    if (d->owner) {
	nadata->owner = gensio_strdup(o, d->owner);
	if (!nadata->owner)
	    goto out_nomem;
    }
    if (d->group) {
	nadata->group = gensio_strdup(o, d->group);
	if (!nadata->group)
	    goto out_nomem;
    }
#endif
    if (d->reuseaddr)
	nadata->opensock_flags |= GENSIO_OPENSOCK_REUSEADDR;

    if (iai)
	nadata->ai = gensio_addr_dup(iai);
    if (!nadata->ai && iai) /* Allow a null ai if it was passed in. */
	goto out_nomem;

    nadata->read_data = o->zalloc(o, d->max_read_size);
    if (!nadata->read_data)
	goto out_nomem;

    nadata->deferred_op_runner = o->alloc_runner(o, udpna_deferred_op, nadata);
    if (!nadata->deferred_op_runner)
	goto out_nomem;

    nadata->enable_done_runner = nadata->o->alloc_runner(nadata->o,
							 udpna_enable_op,
							 nadata);
    if (!nadata->enable_done_runner)
	goto out_nomem;

    nadata->lock = o->alloc_lock(o);
    if (!nadata->lock)
	goto out_nomem;

    nadata->curr_recvaddr = o->addr_alloc_recvfrom(o);
    if (!nadata->curr_recvaddr)
	goto out_nomem;

    nadata->acc = gensio_acc_data_alloc(o, cb, user_data, gensio_acc_udp_func,
					NULL, d->typestr, nadata);
    if (!nadata->acc)
	goto out_nomem;
    gensio_acc_set_is_packet(nadata->acc, true);

    nadata->max_read_size = d->max_read_size;

    *accepter = nadata->acc;
    return 0;

 out_nomem:
    udpna_do_free(nadata);
    return GE_NOMEM;
}

static int
dgram_gensio_accepter_alloc(const void *gdata,
			    const char * const args[],
			    struct gensio_os_funcs *o,
			    gensio_accepter_event cb, void *user_data,
			    int protocol, const char *typestr,
			    struct gensio_accepter **accepter)
{
    const struct gensio_addr *iai = gdata;
    unsigned int i;
    int err, ival;
    bool isudp = protocol == GENSIO_NET_PROTOCOL_UDP;
#if HAVE_UNIX
    unsigned int umode = 6, gmode = 6, omode = 6, mode;
#endif
    struct dgram_accepter_data d;
    GENSIO_DECLARE_PPACCEPTER(p, o, cb, typestr, user_data);

    memset(&d, 0, sizeof(d));
    d.max_read_size = GENSIO_DEFAULT_UDP_BUF_SIZE;
    d.protocol = protocol;
    d.typestr = typestr;

    if (isudp) {
	err = gensio_get_default(o, typestr, "reuseaddr", false,
				 GENSIO_DEFAULT_BOOL, NULL, &ival);
	if (err)
	    return err;
	d.reuseaddr = ival;
    }

    if (!isudp) {
	err = gensio_get_default(o, typestr, "delsock", false,
				 GENSIO_DEFAULT_BOOL, NULL, &ival);
	if (err)
	    return err;
	d.reuseaddr = ival;
    }

    for (i = 0; args && args[i]; i++) {
	if (gensio_pparm_ds(&p, args[i], "readbuf", &d.max_read_size) > 0)
	    continue;
	if (isudp && gensio_pparm_bool(&p, args[i], "reuseaddr",
				       &d.reuseaddr) > 0)
	    continue;
#if HAVE_UNIX
	if (!isudp && gensio_pparm_bool(&p, args[i], "delsock",
				       &d.reuseaddr) > 0)
	    continue;
	if (!isudp && gensio_pparm_mode(&p, args[i], "umode", &umode) > 0) {
	    d.mode_set = true;
	    continue;
	}
	if (!isudp && gensio_pparm_mode(&p, args[i], "gmode", &gmode) > 0) {
	    d.mode_set = true;
	    continue;
	}
	if (!isudp && gensio_pparm_mode(&p, args[i], "omode", &omode) > 0) {
	    d.mode_set = true;
	    continue;
	}
	if (!isudp && gensio_pparm_perm(&p, args[i], "perm", &mode) > 0) {
	    d.mode_set = true;
	    umode = mode >> 6 & 7;
	    gmode = mode >> 3 & 7;
	    omode = mode & 7;
	    continue;
	}
	if (!isudp && gensio_pparm_value(&p, args[i], "owner", &d.owner))
	    continue;
	if (!isudp && gensio_pparm_value(&p, args[i], "group", &d.group))
	    continue;
#endif
	gensio_pparm_unknown_parm(&p, args[i]);
	return GE_INVAL;
    }

#if HAVE_UNIX
    d.mode = umode << 6 | gmode << 3 | omode;
#endif

    return i_dgram_gensio_accepter_alloc(iai, o, cb, user_data, &d, accepter);
}

static int
udp_gensio_accepter_alloc(const void *gdata,
			  const char * const args[],
			  struct gensio_os_funcs *o,
			  gensio_accepter_event cb, void *user_data,
			  struct gensio_accepter **acc)
{
    return dgram_gensio_accepter_alloc(gdata, args, o, cb, user_data,
				       GENSIO_NET_PROTOCOL_UDP, "udp", acc);
}

static int
str_to_dgram_gensio_accepter(const char *str, const char * const args[],
			     struct gensio_os_funcs *o,
			     gensio_accepter_event cb,
			     void *user_data,
			     int protocol, const char *typestr,
			     struct gensio_accepter **acc)
{
    int err;
    struct gensio_addr *ai;

    err = gensio_os_scan_netaddr(o, str, true, protocol, &ai);
    if (err)
	return err;

    err = dgram_gensio_accepter_alloc(ai, args, o, cb, user_data,
				      protocol, typestr, acc);
    gensio_addr_free(ai);

    return err;
}

static int
str_to_udp_gensio_accepter(const char *str, const char * const args[],
			   struct gensio_os_funcs *o,
			   gensio_accepter_event cb,
			   void *user_data,
			   struct gensio_accepter **acc)
{
    return str_to_dgram_gensio_accepter(str, args, o, cb, user_data,
					GENSIO_NET_PROTOCOL_UDP, "udp", acc);
}

static int
unixdgram_gensio_accepter_alloc(const void *gdata,
				const char * const args[],
				struct gensio_os_funcs *o,
				gensio_accepter_event cb, void *user_data,
				struct gensio_accepter **accepter)
{
#if HAVE_UNIX
    const struct gensio_addr *iai = gdata;

    return dgram_gensio_accepter_alloc(iai, args, o, cb, user_data,
				       GENSIO_NET_PROTOCOL_UNIX_DGRAM,
				       "unixdgram",
				       accepter);
#else
    (void) gdata;
    (void) args;
    (void) o;
    (void) cb;
    (void) user_data;
    (void) accepter;
    return GE_NOTSUP;
#endif
}

static int
str_to_unixdgram_gensio_accepter(const char *str, const char * const args[],
				 struct gensio_os_funcs *o,
				 gensio_accepter_event cb,
				 void *user_data,
				 struct gensio_accepter **acc)
{
#if HAVE_UNIX
    return str_to_dgram_gensio_accepter(str, args, o, cb, user_data,
					GENSIO_NET_PROTOCOL_UNIX_DGRAM,
					"unixdgram", acc);
#else
    (void) str;
    (void) args;
    (void) o;
    (void) cb;
    (void) user_data;
    (void) acc;
    return GE_NOTSUP;
#endif
}

static int
dgram_gensio_alloc(const void *gdata, const char * const args[],
		   struct gensio_os_funcs *o,
		   gensio_event cb, void *user_data,
		   int protocol, const char *typestr,
		   struct gensio **new_gensio)
{
    const struct gensio_addr *addr = gdata;
    struct udpn_data *ndata = NULL;
    struct gensio_accepter *accepter;
    struct udpna_data *nadata = NULL;
    struct gensio_addr *laddr = NULL, *mcast = NULL, *tmpaddr, *tmpaddr2;
    int err, ival;
    struct gensio_iod *new_iod = NULL;
    struct dgram_accepter_data d;
    gensiods size;
    unsigned int i, setup;
    bool nocon = false, mcast_loop_set = false, mcast_loop = true;
    bool isudp = protocol == GENSIO_NET_PROTOCOL_UDP;
    unsigned int mttl;
#if HAVE_UNIX
    unsigned int umode = 6, gmode = 6, omode = 6, mode;
#endif
    GENSIO_DECLARE_PPGENSIO(p, o, cb, typestr, user_data);

    memset(&d, 0, sizeof(d));
    d.max_read_size = GENSIO_DEFAULT_UDP_BUF_SIZE;
    d.protocol = protocol;
    d.typestr = typestr;

    err = gensio_get_defaultaddr(o, typestr, "laddr", false,
				 protocol, true, false, &laddr);
    if (err && err != GE_NOTSUP) {
	gensio_log(o, GENSIO_LOG_ERR, "Invalid default dgram laddr: %s",
		   gensio_err_to_str(err));
	return err;
    }
    err = gensio_get_default(o, typestr, "reuseaddr", false,
			     GENSIO_DEFAULT_BOOL, NULL, &ival);
    if (err)
	return err;
    d.reuseaddr = ival;
    err = gensio_get_default(o, typestr, "mttl", false,
			     GENSIO_DEFAULT_INT, NULL, &ival);
    if (err)
	return err;
    mttl = ival;

    err = GE_INVAL;
    for (i = 0; args && args[i]; i++) {
	if (gensio_pparm_ds(&p, args[i], "readbuf", &d.max_read_size) > 0)
	    continue;
	tmpaddr = NULL;
	if (gensio_pparm_addrs(&p, args[i], "laddr", protocol,
			       true, false, &tmpaddr) > 0) {
	    if (laddr)
		gensio_addr_free(laddr);
	    laddr = tmpaddr;
	    continue;
	}
	if (isudp && gensio_pparm_addrs_noport(&p, args[i], "mcast",
					       GENSIO_NET_PROTOCOL_UDP,
					       &tmpaddr) > 0) {
	    if (mcast) {
		tmpaddr2 = gensio_addr_cat(mcast, tmpaddr);
		if (!tmpaddr2) {
		    err = GE_NOMEM;
		    goto parm_err;
		}
		gensio_addr_free(mcast);
		gensio_addr_free(tmpaddr);
		mcast = tmpaddr2;
	    } else {
		mcast = tmpaddr;
	    }
	    continue;
	}
	if (gensio_pparm_bool(&p, args[i], "nocon", &nocon) > 0)
	    continue;
	if (isudp && gensio_pparm_uint(&p, args[i], "mttl", &mttl) > 0) {
	    if (mttl < 1 || mttl > 255) {
		err = GE_INVAL;
		goto parm_err;
	    }
	    continue;
	}
	if (isudp && gensio_pparm_bool(&p, args[i], "mloop", &mcast_loop) > 0) {
	    mcast_loop_set = true;
	    continue;
	}
	if (isudp && gensio_pparm_bool(&p, args[i], "reuseaddr",
				       &d.reuseaddr) > 0)
	    continue;
#if HAVE_UNIX
	if (!isudp && gensio_pparm_mode(&p, args[i], "umode", &umode) > 0) {
	    d.mode_set = true;
	    continue;
	}
	if (!isudp && gensio_pparm_mode(&p, args[i], "gmode", &gmode) > 0) {
	    d.mode_set = true;
	    continue;
	}
	if (!isudp && gensio_pparm_mode(&p, args[i], "omode", &omode) > 0) {
	    d.mode_set = true;
	    continue;
	}
	if (!isudp && gensio_pparm_perm(&p, args[i], "perm", &mode) > 0) {
	    d.mode_set = true;
	    umode = mode >> 6 & 7;
	    gmode = mode >> 3 & 7;
	    omode = mode & 7;
	    continue;
	}
	if (!isudp && gensio_pparm_value(&p, args[i], "owner", &d.owner))
	    continue;
	if (!isudp && gensio_pparm_value(&p, args[i], "group", &d.group))
	    continue;
#endif
	gensio_pparm_unknown_parm(&p, args[i]);
    parm_err:
	if (laddr)
	    gensio_addr_free(laddr);
	if (mcast)
	    gensio_addr_free(mcast);
	return err;
    }

#if HAVE_UNIX
    d.mode = umode << 6 | gmode << 3 | omode;
#endif

    err = o->socket_open(o, addr, protocol, &new_iod);
    if (err)
	goto err_cleanup;

#if HAVE_UNIX
    if (laddr && protocol != GENSIO_NET_PROTOCOL_UDP) {
	err = netna_setup_unix_perms(o, laddr, d.mode_set, d.mode,
				     d.owner, d.group);
	if (err)
	    goto err_cleanup;
    }
#endif

    setup = GENSIO_SET_OPENSOCK_REUSEADDR;
    if (d.reuseaddr)
	setup |= GENSIO_OPENSOCK_REUSEADDR;

    err = o->socket_set_setup(new_iod, setup, addr, laddr);
    if (err)
	goto err_cleanup;

    if (mcast) {
	err = o->mcast_add(new_iod, mcast, 0, false);
	if (err)
	    goto err_cleanup;
	gensio_addr_free(mcast);
	mcast = NULL;
    }

    if (mcast_loop_set) {
	size = sizeof(mcast_loop);
	err = o->sock_control(new_iod, GENSIO_SOCKCTL_SET_MCAST_LOOP,
			      &mcast_loop, &size);
	if (err)
	    goto err_cleanup;
    }

    if (mttl > 1) {
	size = sizeof(mttl);
	err = o->sock_control(new_iod, GENSIO_SOCKCTL_SET_MCAST_TTL,
			      &mttl, &size);
	if (err)
	    goto err_cleanup;
    }

    /* Allocate a dummy network accepter. */
    err = i_dgram_gensio_accepter_alloc(NULL, o, NULL, NULL, &d, &accepter);
    if (err)
	goto err_cleanup;

    nadata = gensio_acc_get_gensio_data(accepter);
    nadata->is_dummy = true;
    nadata->nocon = nocon;
    nadata->laddr = laddr;
    laddr = NULL;

    nadata->fds = o->zalloc(o, sizeof(*nadata->fds));
    if (!nadata->fds) {
	err = GE_NOMEM;
	goto err_cleanup;
    }
    nadata->fds->family = gensio_addr_get_nettype(addr);
    nadata->fds->iod = new_iod;
    nadata->nr_fds = 1;
    /* fd belongs to udpn now, updn_do_free() will close it. */

    nadata->closed = true; /* Free nadata when ndata is freed. */
    nadata->freed = true;

    ndata = udp_alloc_gensio(nadata, new_iod, addr,
			     cb, user_data, &nadata->closed_udpns);
    if (!ndata) {
	err = GE_NOMEM;
    } else {
	gensio_set_is_client(ndata->io, true);
	nadata->udpn_count = 1;
	err = o->set_fd_handlers(new_iod, nadata,
				 udpna_readhandler, udpna_writehandler, NULL,
				 udpna_fd_cleared);
    }

    if (err) {
	if (nadata->laddr && protocol != GENSIO_NET_PROTOCOL_UDP)
	    netna_rm_unix_socket(laddr);
	if (ndata)
	    udpn_do_free(ndata);
	udpna_do_free(nadata);
    } else {
	*new_gensio = ndata->io;
    }

    return err;

 err_cleanup:
    if (new_iod) {
	o->close(&new_iod);
	if (laddr && protocol != GENSIO_NET_PROTOCOL_UDP)
	    netna_rm_unix_socket(laddr);
    }
    if (laddr)
	gensio_addr_free(laddr);
    if (mcast)
	gensio_addr_free(mcast);
    if (nadata)
	udpna_do_free(nadata);
    return err;
}

static int
str_to_dgram_gensio(const char *str, const char * const args[],
		    struct gensio_os_funcs *o,
		    gensio_event cb, void *user_data,
		    int protocol, const char *typestr,
		    struct gensio **new_gensio)
{
    struct gensio_addr *addr;
    int err;

    err = gensio_os_scan_netaddr(o, str, false, protocol, &addr);
    if (err)
	return err;

    err = dgram_gensio_alloc(addr, args, o, cb, user_data,
			     protocol, typestr, new_gensio);
    gensio_addr_free(addr);
    return err;
}

static int
udp_gensio_alloc(const void *gdata, const char * const args[],
		 struct gensio_os_funcs *o,
		 gensio_event cb, void *user_data,
		 struct gensio **new_gensio)
{
    return dgram_gensio_alloc(gdata, args, o, cb, user_data,
			      GENSIO_NET_PROTOCOL_UDP, "udp", new_gensio);
}

static int
str_to_udp_gensio(const char *str, const char * const args[],
		  struct gensio_os_funcs *o,
		  gensio_event cb, void *user_data,
		  struct gensio **new_gensio)
{
    return str_to_dgram_gensio(str, args, o, cb, user_data,
			       GENSIO_NET_PROTOCOL_UDP, "udp", new_gensio);
}

static int
unixdgram_gensio_alloc(const void *gdata, const char * const args[],
		       struct gensio_os_funcs *o,
		       gensio_event cb, void *user_data,
		       struct gensio **new_gensio)
{
#if HAVE_UNIX
    const struct gensio_addr *iai = gdata;

    return dgram_gensio_alloc(iai, args, o, cb, user_data,
			      GENSIO_NET_PROTOCOL_UNIX_DGRAM, "unixdgram",
			      new_gensio);
#else
    (void) gdata;
    (void) args;
    (void) o;
    (void) cb;
    (void) user_data;
    (void) new_gensio;
    return GE_NOTSUP;
#endif
}

static int
str_to_unixdgram_gensio(const char *str, const char * const args[],
			struct gensio_os_funcs *o,
			gensio_event cb, void *user_data,
			struct gensio **new_gensio)
{
#if HAVE_UNIX
    return str_to_dgram_gensio(str, args, o, cb, user_data,
			       GENSIO_NET_PROTOCOL_UNIX_DGRAM, "unixdgram",
			       new_gensio);
#else
    (void) str;
    (void) args;
    (void) o;
    (void) cb;
    (void) user_data;
    (void) new_gensio;
    return GE_NOTSUP;
#endif
}

int
gensio_init_dgram(struct gensio_os_funcs *o)
{
    int rv;

    rv = register_gensio(o, "udp", str_to_udp_gensio, udp_gensio_alloc);
    if (rv)
	return rv;
    rv = register_gensio_accepter(o, "udp", str_to_udp_gensio_accepter,
				  udp_gensio_accepter_alloc);
    if (rv)
	return rv;
    rv = register_gensio(o, "unixdgram", str_to_unixdgram_gensio,
			 unixdgram_gensio_alloc);
    if (rv)
	return rv;
    rv = register_gensio_accepter(o, "unixdgram",
				  str_to_unixdgram_gensio_accepter,
				  unixdgram_gensio_accepter_alloc);
    if (rv)
	return rv;
    return 0;
}
