package rpcutils

import (
	"context"
	"time"
)

func IsRest(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	plain, ok := ctx.(*PlainContext)
	return ok && !plain.IsConsole
}

type PlainContext struct {
	UserType  string
	UserId    int64
	IsConsole bool

	ctx context.Context
}

func NewPlainContext(userType string, userId int64) *PlainContext {
	return NewPlainContextWithParent(context.Background(), userType, userId)
}

func NewPlainContextWithParent(parent context.Context, userType string, userId int64) *PlainContext {
	if parent == nil {
		parent = context.Background()
	}
	return &PlainContext{
		UserType: userType,
		UserId:   userId,
		ctx:      parent,
	}
}

func NewConsoleContext(parent context.Context, adminId int64) *PlainContext {
	ctx := NewPlainContextWithParent(parent, UserTypeAdmin, adminId)
	ctx.IsConsole = true
	return ctx
}

func (this *PlainContext) Deadline() (deadline time.Time, ok bool) {
	return this.ctx.Deadline()
}

func (this *PlainContext) Done() <-chan struct{} {
	return this.ctx.Done()
}

func (this *PlainContext) Err() error {
	return this.ctx.Err()
}

func (this *PlainContext) Value(key interface{}) interface{} {
	return this.ctx.Value(key)
}
