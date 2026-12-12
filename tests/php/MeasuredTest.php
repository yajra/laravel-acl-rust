<?php

namespace Yajra\Acl\Tests;

use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Yajra\Acl\Middleware\CanAtLeastMiddleware;
use Yajra\Acl\Middleware\PermissionMiddleware;
use Yajra\Acl\Middleware\RoleMiddleware;
use Yajra\Acl\Models\Permission;

class MeasuredTest extends TestCase
{
    public function test_measured_transitions(): void
    {
        $posts = Permission::createResource('Posts');
        $this->assertSame(['viewAny-posts', 'view-posts', 'create-posts', 'update-posts', 'delete-posts'], $posts->pluck('slug')->all());
        $this->assertSame([false], $posts->pluck('system')->unique()->values()->all());
        $this->assertCount(0, Permission::createResource('Posts'));
        $p = 'create-posts';
        $user = $this->createUser('editor');
        $role = $this->createRole('editor');
        $user->attachRole($role);
        Auth::login($user);
        $states = [];
        $observe = function () use (&$states, $user, $role, $p) {
            $u = $user->fresh();
            $states[] = [
                $u->can($p), $u->canAtLeast($p),
                DB::table('permission_user')->where('user_id', $u->id)->count(),
                DB::table('permission_role')->where('role_id', $role->id)->count(),
                count($u->getPermissions()),
            ];
        };
        $user->grantPermissionBySlug('missing');
        $observe();
        $user->grantPermission($p);
        $observe();
        $role->grantPermission($p);
        $observe();
        $user->revokePermission($p);
        $observe();
        $role->revokePermission($p);
        $observe();
        $this->assertSame([
            [false, false, 0, 0, 0], [true, false, 1, 0, 1],
            [true, true, 1, 1, 1], [true, true, 0, 1, 1], [false, false, 0, 0, 0],
        ], $states);
        $user->grantPermission($p);
        $user->grantPermission($p);
        $this->assertCount(1, $user->fresh()->getPermissions());
        $this->assertSame(2, $user->revokePermission($p));
        $role->grantPermission($p);
        $role->grantPermission($p);
        $this->assertSame([true, false, true, false], [$role->can($p), $role->can([$p]), $role->can([]), $role->canAtLeast([])]);
        $entity = new Permission;
        $entity->user_id = $user->id;
        $this->assertFalse($user->owns($entity));
        $entity->user_id = 'id';
        $this->assertTrue($user->owns($entity));
        $this->expectException(ModelNotFoundException::class);
        $user->grantPermission('missing');
    }

    public function test_measured_guest_responses(): void
    {
        $role = app('laravel-acl.directives.role');
        $any = app('laravel-acl.directives.canAtLeast');
        $this->assertTrue($role->handle('guest'));
        $this->assertFalse($role->handle(['guest']));
        $this->assertFalse($any->handle('view-article'));
        $this->createRole('guest')->grantPermission('view-article');
        $this->assertTrue($any->handle('view-article'));
        $request = Request::create('/');
        $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        $next = fn () => $this->fail('Unexpected access');
        foreach ([new RoleMiddleware, new PermissionMiddleware] as $guard) {
            $response = $guard->handle($request, $next, 'view-article');
            $this->assertSame(401, $response->getStatusCode());
            $this->assertSame(['error' => [
                'status_code' => 401,
                'code' => 'INSUFFICIENT_PERMISSIONS',
                'description' => 'You are not authorized to access this resource.',
            ]], $response->getData(true));
        }
        try {
            (new CanAtLeastMiddleware)->handle($request, $next, 'view-article');
            $this->fail('Expected 403');
        } catch (HttpException $e) {
            $this->assertSame(403, $e->getStatusCode());
            $this->assertSame('You are not allowed to view this content!', $e->getMessage());
        }
    }
}
